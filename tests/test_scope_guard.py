"""Tests for backend/scope_guard.py."""

import os
import sys
import tempfile
import importlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))


def _fresh_scope_module(tmp_dir):
    import scope_guard as sg
    importlib.reload(sg)
    sg.SCOPE_FILE = os.path.join(tmp_dir, "scope.json")
    return sg


def test_disabled_by_default_allows_everything():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        allowed, reason = sg.check_target("anything.example.com")
        assert allowed is True


def test_enabled_with_empty_allowlist_fails_closed():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True)
        allowed, reason = sg.check_target("example.com")
        assert allowed is False


def test_exact_match_allowed():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["example.com"])
        allowed, reason = sg.check_target("example.com")
        assert allowed is True


def test_out_of_scope_target_blocked():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["example.com"])
        allowed, reason = sg.check_target("evil.com")
        assert allowed is False


def test_wildcard_matches_subdomain_and_parent():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["*.example.com"])
        assert sg.check_target("sub.example.com")[0] is True
        assert sg.check_target("deep.sub.example.com")[0] is True
        assert sg.check_target("example.com")[0] is True
        assert sg.check_target("notexample.com")[0] is False


def test_deny_overrides_allow():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["*.example.com"], deny=["billing.example.com"])
        allowed, reason = sg.check_target("billing.example.com")
        assert allowed is False
        # Sibling subdomain should still be fine.
        assert sg.check_target("app.example.com")[0] is True


def test_set_scope_accepts_comma_separated_string():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow="example.com, foo.com,bar.com")
        scope = sg.get_scope()
        assert set(scope["allow"]) == {"example.com", "foo.com", "bar.com"}


def test_empty_target_blocked():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["example.com"])
        allowed, reason = sg.check_target("")
        assert allowed is False


def test_scope_persists_across_reload():
    with tempfile.TemporaryDirectory() as tmp:
        sg = _fresh_scope_module(tmp)
        sg.set_scope(enabled=True, allow=["persisted.com"])
        # Simulate a fresh process reading the same file.
        scope = sg._load()
        assert scope["enabled"] is True
        assert "persisted.com" in scope["allow"]
