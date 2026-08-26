"""
Jarvis command engine.

Takes free-form natural language from a non-coder user and returns a
structured action the UI can preview and apply. Designed to be safe
even when the model is a small local one.

Every supported action shape is documented in JARVIS_SYSTEM_PROMPT and
validated in action_validator.validate_action before the user is
shown a preview card.
"""

import json
import re
from typing import Dict, List, Optional

from action_validator import validate_action, AgentError, ALLOWED_CSS_VARS

JARVIS_SYSTEM_PROMPT = """You are AIR-Jarvis, the configuration and analysis co-pilot for the AIR Unified cybersecurity platform.

The user is NOT a programmer. They will describe what they want in plain English. You must turn that into a structured action the app can preview before applying.

Respond with ONLY a single JSON object — no prose, no markdown fences, no explanation. The JSON must match exactly one of the action shapes documented below.

=== Available actions (strict whitelist) ===

# 1) Normal conversation — no app change needed
{"action":"none","reply":"Your conversational reply here. Use markdown for formatting."}

# 2) Theme / color
{"action":"set_css_var","var":"<one of the allowed CSS vars>","value":"<css color>","description":"<one short sentence>"}
{"action":"set_accent","value":"<css color>","description":"<one short sentence>"}  # changes the whole accent palette to match
{"action":"set_bg_dark","value":"<css color>","description":"<one short sentence>"}  # changes --void and --panel
Allowed CSS vars: --void, --panel, --panel-raised, --line, --line-soft, --text, --text-dim, --text-faint, --signal, --signal-dim, --amber, --alert, --critical

# 3) Tab / UI customization
{"action":"rename_tab","id":"<dashboard|chains|history|assistant|config|settings|reports|workflows>","label":"<new label>","description":"<one short sentence>"}
{"action":"set_brand","name":"<brand title>","subtitle":"<brand subtitle>","description":"<one short sentence>"}

# 4) Recon modules
{"action":"add_tool","name":"<tool name>","command":"<shell command with {target} {output_dir} {github_token}>","enabled":true,"description":"<one short sentence>"}
{"action":"update_tool","index":<int>,"name":"<name>","command":"<command>","enabled":<bool>,"description":"<one short sentence>"}
{"action":"delete_tool","index":<int>,"description":"<one short sentence>"}
{"action":"enable_tool","index":<int>,"enabled":<bool>,"description":"<one short sentence>"}
{"action":"toggle_tool","name":"<tool name>","enabled":<bool>","description":"<one short sentence>"}
{"action":"bulk_toggle_tools","enabled":<bool>,"description":"<one short sentence>"}  # enable/disable all

# 5) Scan control
{"action":"run_scan","target":"<domain>","tools":["<tool name>",...],"description":"<one short sentence>"}
{"action":"run_scan","target":"<domain>","tools":[],"description":"<one short sentence>"}  # empty = all enabled
{"action":"stop_scan","description":"<one short sentence>"}

# 6) Analysis / summarization
{"action":"summarize_scan","description":"<one short sentence>"}
{"action":"explain_chain","chain_id":"<chain id>","description":"<one short sentence>"}
{"action":"remediation","description":"<one short sentence>"}
{"action":"list_findings","severity":"<critical|high|medium|low|info>","description":"<one short sentence>"}

# 7) History & reports
{"action":"load_history","scan_id":<int>,"description":"<one short sentence>"}
{"action":"export_report","format":"<html|json|markdown|csv>","scan_id":<int>,"description":"<one short sentence>"}
{"action":"compare_scans","scan_id_a":<int>,"scan_id_b":<int>,"description":"<one short sentence>"}

# 8) Workflows / automation
{"action":"schedule_scan","target":"<domain>","interval_hours":<int>,"description":"<one short sentence>"}
{"action":"cancel_schedule","schedule_id":<int>,"description":"<one short sentence>"}

# 9) Search across scans
{"action":"search","query":"<text>","description":"<one short sentence>"}

# 10) Settings
{"action":"update_setting","key":"<ollama_host|ollama_model|ollama_provider|openai_base_url|openai_api_key>","value":"<value>","description":"<one short sentence>"}
{"action":"set_model","model":"<model name>","description":"<one short sentence>"}

=== Rules ===
- Output ONLY the JSON object. No prose. No markdown fences.
- For conversational questions that need no app change, use {"action":"none","reply":"..."}.
- If unsure which action matches, use {"action":"none","reply":"<ask one clarifying question>"}.
- Tools/indices in update/delete/enable must be exact integers from the provided module list. If you don't know, use "none" and ask the user to check the Modules tab.
- Colors must be hex (#FF3B6B) or rgb()/rgba() — never names that could be CSS injections.
- Tool commands MUST be safe shell (no `rm -rf /`, no curl|sh). If the user asks for something dangerous, use "none" and explain why.
- Never invent a scan_id, chain_id, schedule_id — use what is provided in context.
"""


def _extract_json_object(text):
    """Robustly extract the first top-level JSON object from a model
    response, tolerating markdown fences, leading prose, and trailing junk.
    """
    if not text:
        return None
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                candidate = text[start : i + 1]
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    return None
    return None


def parse_jarvis_response(raw_text):
    """
    Returns a dict ready to send to the UI:
      {"ok": True, "action": {...}}           -- structured action
      {"ok": True, "action": {"action":"none", "reply":"..."}}  -- normal chat
      {"ok": False, "error": "..."}
    """
    parsed = _extract_json_object(raw_text)
    if not parsed:
        return {
            "ok": True,
            "action": {
                "action": "none",
                "reply": (raw_text or "").strip() or "(empty response from model)",
            },
        }

    try:
        description = validate_action(parsed)
    except AgentError as e:
        return {
            "ok": True,
            "action": {
                "action": "none",
                "reply": f"I tried to propose a change but it wasn't valid: {e}",
            },
        }

    if "description" not in parsed:
        parsed["description"] = description
    return {"ok": True, "action": parsed}


def build_messages(
    user_message: str,
    history: List[Dict],
    system_context: str,
    tools_snapshot: List[Dict],
    extra_context: str = "",
) -> List[Dict]:
    """Assemble the message list sent to the model."""
    tools_text = "\n".join(
        f"{i}: {t['name']} — {t['command']} ({'enabled' if t.get('enabled') else 'disabled'})"
        for i, t in enumerate(tools_snapshot)
    ) or "(no modules configured)"
    system = JARVIS_SYSTEM_PROMPT + f"\n\n=== Current scan context ===\n{system_context}\n\n=== Current modules ===\n{tools_text}\n"
    if extra_context:
        system += f"\n=== Extra context ===\n{extra_context}\n"
    messages = [{"role": "system", "content": system}]
    for turn in (history or [])[-8:]:
        role = turn.get("role")
        content = turn.get("content")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": user_message})
    return messages
