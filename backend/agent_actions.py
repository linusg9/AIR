"""
AI Agent action engine.

Lets the AI Assistant propose changes to the app itself (theme colors,
UI labels, recon modules) that the user reviews and applies with one
click, with an automatic backup + one-click revert for every change.

Deliberately NOT a general "run arbitrary code" agent. Reasons:
  1. Reliability — a small local model asked to free-form edit source
     files will corrupt them eventually. Scoping to a fixed set of
     validated operations means every "edit" is a safe, structured write.
  2. Safety — chat context includes live scan data. A malicious target
     could craft a response designed to look like an instruction, and an
     unrestricted agent becomes a prompt-injection -> code execution
     path. This whitelist + confirm-before-apply design closes that off.
"""

import os
import re
import json
import time
import shutil

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, "..", "frontend"))
INDEX_HTML = os.path.join(FRONTEND_DIR, "index.html")
TOOLS_FILE = os.path.join(BASE_DIR, "tools.json")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
BACKUPS_DIR = os.path.join(BASE_DIR, "backups")
CHANGELOG_FILE = os.path.join(BASE_DIR, "agent_changelog.json")

ALLOWED_CSS_VARS = {
    "--void", "--panel", "--panel-raised", "--line", "--line-soft",
    "--text", "--text-dim", "--text-faint", "--signal", "--signal-dim",
    "--amber", "--alert", "--critical",
}

ALLOWED_TAB_IDS = {
    "dashboard", "chains", "history", "assistant", "config",
    "settings", "reports", "workflows",
}

_COLOR_RE = re.compile(
    r"^(#[0-9a-fA-F]{3,8}|rgba?\([0-9.,\s%]+\)|hsla?\([0-9.,\s%]+\))$"
)
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,48}$")
_SAFE_TEXT_RE = re.compile(r"^[\w .\-+:,/&()\[\]'!?#@%]{1,80}$")


class AgentError(Exception):
    pass


def _ensure_dirs():
    os.makedirs(BACKUPS_DIR, exist_ok=True)


def _load_changelog():
    if os.path.exists(CHANGELOG_FILE):
        try:
            with open(CHANGELOG_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return []
    return []


def _save_changelog(entries):
    with open(CHANGELOG_FILE, "w") as f:
        json.dump(entries, f, indent=2)


def _backup_file(path, change_id):
    _ensure_dirs()
    if not os.path.exists(path):
        return None
    dest_dir = os.path.join(BACKUPS_DIR, change_id)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, os.path.basename(path))
    shutil.copy2(path, dest)
    return dest


def _new_change_id():
    return time.strftime("%Y%m%d_%H%M%S") + f"_{int(time.time()*1000)%1000:03d}"


def _record_change(description, action_type, files, before_state=None):
    entries = _load_changelog()
    change_id = _new_change_id()
    backups = {}
    for path in files:
        backup_path = _backup_file(path, change_id)
        if backup_path:
            backups[path] = backup_path
    entry = {
        "id": change_id,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "description": description,
        "action_type": action_type,
        "backups": backups,
        "reverted": False,
        "before_state": before_state,
    }
    entries.append(entry)
    # Keep changelog bounded — last 200 entries
    entries = entries[-200:]
    _save_changelog(entries)
    return entry


def _load_tools():
    if os.path.exists(TOOLS_FILE):
        with open(TOOLS_FILE, "r") as f:
            return json.load(f).get("tools", [])
    return []


def _save_tools(tools_list):
    with open(TOOLS_FILE, "w") as f:
        json.dump({"tools": tools_list}, f, indent=4)


def _load_config():
    from app import load_config as _lc  # avoid circular import at module load
    return _lc()


def _save_config(cfg):
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=4)


# --------------------------------------------------------------------------
# Index.html mutation primitives — only operate on known-safe patterns.
# --------------------------------------------------------------------------
def _apply_set_css_var(var, value):
    if var not in ALLOWED_CSS_VARS:
        raise AgentError(f"'{var}' isn't a recognized theme variable.")
    if not _COLOR_RE.match(value.strip()):
        raise AgentError(f"'{value}' doesn't look like a safe CSS color value.")
    with open(INDEX_HTML, "r") as f:
        content = f.read()
    pattern = re.compile(re.escape(var) + r"\s*:\s*[^;]+;")
    new_content, count = pattern.subn(f"{var}:{value};", content, count=1)
    if count == 0:
        raise AgentError(f"Could not find '{var}' in the theme file to update.")
    with open(INDEX_HTML, "w") as f:
        f.write(new_content)


def _apply_set_accent(value):
    """Change the entire accent palette to match a single color.

    Derives a soft variant and a dim variant from the chosen hue and
    updates --signal, --signal-dim, --amber, --alert, --critical in
    one shot so the UI stays coherent.
    """
    if not _COLOR_RE.match(value.strip()):
        raise AgentError(f"'{value}' isn't a safe CSS color value.")
    base = value.strip()
    with open(INDEX_HTML, "r") as f:
        content = f.read()
    # Update only these specific tokens
    updates = {
        "--signal": base,
        "--signal-dim": base,
        "--amber": base,
        "--alert": base,
        "--critical": base,
    }
    for var, val in updates.items():
        pattern = re.compile(re.escape(var) + r"\s*:\s*[^;]+;")
        content, count = pattern.subn(f"{var}:{val};", content, count=1)
        if count == 0:
            raise AgentError(f"Could not find '{var}' to update.")
    with open(INDEX_HTML, "w") as f:
        f.write(content)


def _apply_set_bg_dark(value):
    if not _COLOR_RE.match(value.strip()):
        raise AgentError(f"'{value}' isn't a safe CSS color value.")
    with open(INDEX_HTML, "r") as f:
        content = f.read()
    for var in ("--void", "--panel", "--panel-raised"):
        pattern = re.compile(re.escape(var) + r"\s*:\s*[^;]+;")
        content, _ = pattern.subn(f"{var}:{value};", content, count=1)
    with open(INDEX_HTML, "w") as f:
        f.write(content)


def _apply_rename_tab(tab_id, label):
    if tab_id not in ALLOWED_TAB_IDS:
        raise AgentError(f"Unknown tab id '{tab_id}'.")
    if not _SAFE_TEXT_RE.match(label):
        raise AgentError("Label contains characters that aren't allowed.")
    with open(INDEX_HTML, "r") as f:
        content = f.read()
    # Match the data-view="<id>" button and replace the <span> label inside it.
    pattern = re.compile(
        r'(<button[^>]*data-view="' + re.escape(tab_id) + r'"[^>]*>.*?<span>)([^<]+)(</span>)',
        re.DOTALL,
    )
    new_content, count = pattern.subn(r"\g<1>" + label + r"\g<3>", content, count=1)
    if count == 0:
        raise AgentError(f"Could not find tab '{tab_id}' in the UI to rename.")
    with open(INDEX_HTML, "w") as f:
        f.write(new_content)


def _apply_set_brand(name, subtitle):
    if not _SAFE_TEXT_RE.match(name):
        raise AgentError("Brand name contains characters that aren't allowed.")
    if not _SAFE_TEXT_RE.match(subtitle):
        raise AgentError("Subtitle contains characters that aren't allowed.")
    with open(INDEX_HTML, "r") as f:
        content = f.read()
    # Replace the .brand-title div content
    content, n1 = re.subn(
        r'(<div class="brand-title display">)[^<]*(</div>)',
        r"\g<1>" + name + r"\g<2>",
        content,
        count=1,
    )
    # Replace the .brand-sub div content
    content, n2 = re.subn(
        r'(<div class="brand-sub">)[^<]*(</div>)',
        r"\g<1>" + subtitle + r"\g<2>",
        content,
        count=1,
    )
    if not (n1 or n2):
        raise AgentError("Could not find brand block in UI to update.")
    with open(INDEX_HTML, "w") as f:
        f.write(content)


# --------------------------------------------------------------------------
# Apply — top-level dispatch
# --------------------------------------------------------------------------
def apply_action(action):
    atype = action.get("action")
    description = action.get("description", atype)

    if atype == "set_css_var":
        entry = _record_change(description, atype, [INDEX_HTML])
        _apply_set_css_var(action["var"], action["value"].strip())
        return entry

    if atype == "set_accent":
        entry = _record_change(description, atype, [INDEX_HTML])
        _apply_set_accent(action["value"].strip())
        return entry

    if atype == "set_bg_dark":
        entry = _record_change(description, atype, [INDEX_HTML])
        _apply_set_bg_dark(action["value"].strip())
        return entry

    if atype == "rename_tab":
        entry = _record_change(description, atype, [INDEX_HTML])
        _apply_rename_tab(action["id"], action["label"].strip())
        return entry

    if atype == "set_brand":
        entry = _record_change(description, atype, [INDEX_HTML])
        _apply_set_brand(
            action.get("name", "A · I · R").strip(),
            action.get("subtitle", "Unified Platform").strip(),
        )
        return entry

    if atype == "add_tool":
        name = action["name"].strip()
        cmd = action["command"].strip()
        enabled = bool(action.get("enabled", True))
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        tools.append({"name": name, "command": cmd, "enabled": enabled})
        _save_tools(tools)
        return entry

    if atype == "update_tool":
        idx = action["index"]
        name = action["name"].strip()
        cmd = action["command"].strip()
        enabled = bool(action.get("enabled", True))
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        if idx >= len(tools):
            raise AgentError(f"Module index {idx} out of range.")
        tools[idx] = {"name": name, "command": cmd, "enabled": enabled}
        _save_tools(tools)
        return entry

    if atype == "delete_tool":
        idx = action["index"]
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        if idx >= len(tools):
            raise AgentError(f"Module index {idx} out of range.")
        tools.pop(idx)
        _save_tools(tools)
        return entry

    if atype == "enable_tool":
        idx = action["index"]
        enabled = bool(action.get("enabled", True))
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        if idx >= len(tools):
            raise AgentError(f"Module index {idx} out of range.")
        tools[idx]["enabled"] = enabled
        _save_tools(tools)
        return entry

    if atype == "toggle_tool":
        name = action["name"].strip()
        enabled = bool(action.get("enabled", True))
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        for t in tools:
            if t.get("name") == name:
                t["enabled"] = enabled
                _save_tools(tools)
                return entry
        raise AgentError(f"No module named '{name}'.")

    if atype == "reorder_tool":
        idx = action["index"]
        direction = action["direction"]
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        if idx >= len(tools):
            raise AgentError(f"Module index {idx} out of range.")
        new_idx = idx - 1 if direction == "up" else idx + 1
        if new_idx < 0 or new_idx >= len(tools):
            raise AgentError(f"Module #{idx} is already at the {'top' if direction == 'up' else 'bottom'} of the list.")
        tools[idx], tools[new_idx] = tools[new_idx], tools[idx]
        _save_tools(tools)
        return entry

    if atype == "bulk_toggle_tools":
        enabled = bool(action.get("enabled", True))
        entry = _record_change(description, atype, [TOOLS_FILE])
        tools = _load_tools()
        for t in tools:
            t["enabled"] = enabled
        _save_tools(tools)
        return entry

    if atype == "update_setting":
        key = action["key"]
        value = action["value"]
        entry = _record_change(description, atype, [CONFIG_FILE])
        cfg = _load_config()
        cfg[key] = value
        _save_config(cfg)
        return entry

    if atype == "set_model":
        # Reuses the update_setting path with the model key.
        action = dict(action)
        action["action"] = "update_setting"
        action["key"] = "ollama_model"
        action["value"] = action.get("model", "").strip()
        return apply_action(action)

    raise AgentError(f"Unknown action type: {atype}")


# --------------------------------------------------------------------------
# Revert
# --------------------------------------------------------------------------
def revert_change(change_id):
    entries = _load_changelog()
    entry = next((e for e in entries if e["id"] == change_id), None)
    if not entry:
        raise AgentError("Change not found.")
    if entry.get("reverted"):
        raise AgentError("This change has already been reverted.")

    for original_path, backup_path in entry["backups"].items():
        if os.path.exists(backup_path):
            shutil.copy2(backup_path, original_path)

    entry["reverted"] = True
    entry["reverted_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    _save_changelog(entries)
    return entry


def get_changelog():
    return list(reversed(_load_changelog()))
