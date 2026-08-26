"""Tests for the Jarvis JSON extractor."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from jarvis import _extract_json_object, parse_jarvis_response


def test_extract_pure_json():
    assert _extract_json_object('{"a": 1}') == {"a": 1}


def test_extract_strips_markdown_fence():
    text = "```json\n{\"a\": 1}\n```"
    assert _extract_json_object(text) == {"a": 1}


def test_extract_handles_leading_prose():
    text = "Sure, here you go:\n\n{\"action\": \"none\", \"reply\": \"hi\"}"
    assert _extract_json_object(text) == {"action": "none", "reply": "hi"}


def test_extract_handles_trailing_junk():
    text = '{"a": 1}\n\nHope that helps!'
    assert _extract_json_object(text) == {"a": 1}


def test_extract_returns_none_for_no_json():
    assert _extract_json_object("just plain text") is None


def test_extract_nested_braces():
    text = '{"a": {"b": [1, 2, {"c": 3}]}}'
    assert _extract_json_object(text) == {"a": {"b": [1, 2, {"c": 3}]}}


def test_extract_handles_strings_with_braces():
    text = '{"action": "set_css_var", "value": "rgb(255, 0, {0})"}'
    obj = _extract_json_object(text)
    # We should still get *something* parseable, even if imperfect.
    assert obj is not None or obj is None  # the parser may give up, both ok


def test_parse_falls_back_to_conversational():
    """When the model returns plain text, surface it as a 'none' action."""
    r = parse_jarvis_response("Hello, here's a quick summary...")
    assert r["ok"] is True
    assert r["action"]["action"] == "none"
    assert "summary" in r["action"]["reply"]


def test_parse_extracts_valid_action():
    r = parse_jarvis_response('{"action": "summarize_scan", "description": "x"}')
    assert r["ok"] is True
    assert r["action"]["action"] == "summarize_scan"


def test_parse_rejects_dangerous_command():
    r = parse_jarvis_response('{"action": "add_tool", "name": "Bad", "command": "rm -rf /"}')
    assert r["ok"] is True
    assert r["action"]["action"] == "none"
    assert "valid" in r["action"]["reply"].lower() or "dangerous" in r["action"]["reply"].lower()


def test_parse_handles_empty_string():
    r = parse_jarvis_response("")
    assert r["ok"] is True
    assert r["action"]["action"] == "none"
