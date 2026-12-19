"""
Validation for every Jarvis action before the user is shown a preview
card. Each action is a fixed, structured shape — never a free-form
"edit this file" command — so a small local model can never accidentally
(or maliciously) break the app.

The user still has to click Apply for anything to actually run, and
every applied change is auto-backed-up and one-click revertable.
"""

import re

ALLOWED_CSS_VARS = {
    "--void", "--panel", "--panel-raised", "--line", "--line-soft",
    "--text", "--text-dim", "--text-faint", "--signal", "--signal-dim",
    "--amber", "--alert", "--critical",
}

ALLOWED_TAB_IDS = {
    "dashboard", "chains", "history", "assistant", "config",
    "settings", "reports", "workflows",
}

ALLOWED_SETTINGS_KEYS = {
    "ollama_host", "ollama_model", "ollama_provider",
    "openai_base_url", "openai_api_key",
    "ollama_num_predict", "ollama_num_ctx", "ollama_temperature",
    "rag_enabled", "cve_lookup_enabled",
}

BOOLEAN_SETTINGS_KEYS = {"rag_enabled", "cve_lookup_enabled"}

ALLOWED_REPORT_FORMATS = {"html", "json", "markdown", "md", "csv"}

# CSS color must be a single safe value — no url(), no semicolons, no braces.
_COLOR_RE = re.compile(
    r"^(#[0-9a-fA-F]{3,8}|rgba?\([0-9.,\s%]+\)|hsla?\([0-9.,\s%]+\))$"
)
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,48}$")
_SAFE_TEXT_RE = re.compile(r"^[\w .\-+:,/&()\[\]'!?#@%]{1,80}$")
_TARGET_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-_.]{0,251}[A-Za-z0-9])?$")

# Things a recon command should never contain.
_DANGEROUS_PATTERNS = [
    re.compile(p) for p in [
        r"rm\s+-rf\s+/",
        r":\(\)\{.*:\|:&.*\};:",
        r"curl[^|]*\|\s*(sh|bash)\b",
        r"wget[^|]*\|\s*(sh|bash)\b",
        r"\bdd\s+if=/dev/(zero|urandom)\b",
        r"mkfs\.",
        r"\b(shutdown|reboot|halt|poweroff)\b",
    ]
]


class AgentError(Exception):
    pass


def _safe_text(label: str, value: str) -> str:
    value = (value or "").strip()
    if not _SAFE_TEXT_RE.match(value):
        raise AgentError(f"{label} contains characters that aren't allowed.")
    return value


def validate_action(action):
    """Raises AgentError if invalid. Returns a short human description."""
    if not isinstance(action, dict):
        raise AgentError("Action must be a JSON object.")
    atype = action.get("action")
    if not atype:
        raise AgentError("Action missing 'action' field.")

    if atype == "none":
        reply = (action.get("reply") or "").strip()
        if not reply:
            raise AgentError("Conversational reply cannot be empty.")
        return "Conversational reply"

    if atype == "set_css_var":
        var = action.get("var", "")
        value = action.get("value", "")
        if var not in ALLOWED_CSS_VARS:
            raise AgentError(f"'{var}' isn't a recognized theme variable.")
        if not _COLOR_RE.match(str(value).strip()):
            raise AgentError(f"'{value}' doesn't look like a safe CSS color value.")
        return f"Set theme variable {var} to {value}"

    if atype == "set_accent":
        value = action.get("value", "")
        if not _COLOR_RE.match(str(value).strip()):
            raise AgentError(f"'{value}' isn't a safe CSS color value.")
        return f"Recolor the entire accent palette around {value}"

    if atype == "set_bg_dark":
        value = action.get("value", "")
        if not _COLOR_RE.match(str(value).strip()):
            raise AgentError(f"'{value}' isn't a safe CSS color value.")
        return f"Change the dark background to {value}"

    if atype == "rename_tab":
        tab_id = action.get("id", "")
        if tab_id not in ALLOWED_TAB_IDS:
            raise AgentError(f"Unknown tab id '{tab_id}'.")
        label = _safe_text("label", action.get("label", ""))
        return f"Rename tab '{tab_id}' to '{label}'"

    if atype == "set_brand":
        name = _safe_text("name", action.get("name", "A · I · R"))
        subtitle = _safe_text("subtitle", action.get("subtitle", "Unified Platform"))
        return f"Change brand to '{name}' / '{subtitle}'"

    if atype in ("add_tool", "update_tool"):
        name = (action.get("name") or "").strip()
        command = (action.get("command") or "").strip()
        if not _TOOL_NAME_RE.match(name):
            raise AgentError("Tool name must be short alphanumeric text.")
        if not command:
            raise AgentError("Tool command cannot be empty.")
        for p in _DANGEROUS_PATTERNS:
            if p.search(command):
                raise AgentError("That command looks dangerous and is blocked.")
        if atype == "update_tool":
            idx = action.get("index")
            if not isinstance(idx, int) or idx < 0:
                raise AgentError("Invalid tool index.")
            return f"Update module #{idx} ('{name}')"
        return f"Add new module '{name}'"

    if atype in ("enable_tool", "delete_tool"):
        idx = action.get("index")
        if not isinstance(idx, int) or idx < 0:
            raise AgentError("Invalid tool index.")
        if atype == "delete_tool":
            return f"Delete module #{idx}"
        return f"{'Enable' if action.get('enabled') else 'Disable'} module #{idx}"

    if atype == "toggle_tool":
        name = (action.get("name") or "").strip()
        if not _TOOL_NAME_RE.match(name):
            raise AgentError("Tool name must be short alphanumeric text.")
        return f"{'Enable' if action.get('enabled') else 'Disable'} module '{name}'"

    if atype == "reorder_tool":
        idx = action.get("index")
        direction = action.get("direction")
        if not isinstance(idx, int) or idx < 0:
            raise AgentError("Invalid tool index.")
        if direction not in ("up", "down"):
            raise AgentError("direction must be 'up' or 'down'.")
        return f"Move module #{idx} {direction}"

    if atype == "bulk_toggle_tools":
        return f"{'Enable' if action.get('enabled') else 'Disable'} ALL modules"

    if atype == "run_scan":
        target = (action.get("target") or "").strip()
        if not _TARGET_RE.match(target):
            raise AgentError("Target must be a plain domain like example.com")
        tools = action.get("tools") or []
        if not isinstance(tools, list):
            raise AgentError("'tools' must be a list.")
        return f"Start scan on {target}"

    if atype == "stop_scan":
        return "Stop the running scan"

    if atype == "summarize_scan":
        return "Summarize the current scan findings"

    if atype == "explain_chain":
        chain_id = _safe_text("chain_id", action.get("chain_id", ""))
        return f"Explain exploit chain {chain_id}"

    if atype == "remediation":
        return "Generate a remediation plan for current findings"

    if atype == "list_findings":
        sev = (action.get("severity") or "all").lower()
        if sev not in ("critical", "high", "medium", "low", "info", "all"):
            raise AgentError("Invalid severity.")
        return f"List {sev} findings"

    if atype == "load_history":
        sid = action.get("scan_id")
        if not isinstance(sid, int) or sid < 0:
            raise AgentError("scan_id must be a non-negative integer.")
        return f"Load scan #{sid} from history"

    if atype == "export_report":
        fmt = (action.get("format") or "").lower()
        if fmt not in ALLOWED_REPORT_FORMATS:
            raise AgentError(f"Unsupported format '{fmt}'.")
        sid = action.get("scan_id")
        if not isinstance(sid, int) or sid < 0:
            raise AgentError("scan_id must be a non-negative integer.")
        return f"Export scan #{sid} as {fmt.upper()}"

    if atype == "compare_scans":
        a, b = action.get("scan_id_a"), action.get("scan_id_b")
        if not (isinstance(a, int) and isinstance(b, int) and a >= 0 and b >= 0):
            raise AgentError("scan_id_a and scan_id_b must be integers.")
        return f"Compare scans #{a} and #{b}"

    if atype == "schedule_scan":
        target = (action.get("target") or "").strip()
        if not _TARGET_RE.match(target):
            raise AgentError("Target must be a plain domain.")
        interval = action.get("interval_hours")
        if not isinstance(interval, (int, float)) or interval <= 0:
            raise AgentError("interval_hours must be a positive number.")
        return f"Schedule {target} scan every {interval}h"

    if atype == "cancel_schedule":
        sid = action.get("schedule_id")
        if not isinstance(sid, int) or sid < 0:
            raise AgentError("schedule_id must be an integer.")
        return f"Cancel schedule #{sid}"

    if atype == "search":
        q = (action.get("query") or "").strip()
        if not q or len(q) > 200:
            raise AgentError("Search query must be 1-200 characters.")
        return f"Search scans for '{q}'"

    if atype == "update_setting":
        key = action.get("key", "")
        if key not in ALLOWED_SETTINGS_KEYS:
            raise AgentError(f"Setting '{key}' isn't editable by the assistant.")
        if key in BOOLEAN_SETTINGS_KEYS:
            value = action.get("value")
            if isinstance(value, str):
                value = value.strip().lower() in ("true", "1", "yes", "on")
            if not isinstance(value, bool):
                raise AgentError(f"Setting '{key}' must be true or false.")
            return f"{'Enable' if value else 'Disable'} {key.replace('_', ' ')}"
        value = (action.get("value") or "").strip()
        if not value or len(value) > 500:
            raise AgentError("Setting value looks invalid.")
        if key == "ollama_provider" and value not in ("ollama", "openai_compat"):
            raise AgentError("ollama_provider must be 'ollama' or 'openai_compat'.")
        return f"Update setting {key}"

    if atype == "set_model":
        model = (action.get("model") or "").strip()
        if not model or len(model) > 100:
            raise AgentError("Model name looks invalid.")
        return f"Switch model to {model}"

    raise AgentError(f"Unknown action type: '{atype}'")
