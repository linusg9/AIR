"""
Scope Guard: hard-blocks scans against targets that aren't explicitly
authorized, and lets you exclude specific subdomains even when the
parent domain is in scope — mirroring how real bug bounty programs
publish scope (e.g. "*.example.com in scope, except billing.example.com").

This is a genuine safety feature, not a formality: the single most
common way hunters get removed from a program is scanning an
out-of-scope asset that happens to share infrastructure or a parent
domain with an in-scope one. Making this a hard block (not just a
warning) means a typo or a moment of carelessness can't slip through.

Persisted as simple JSON, not a database table — this is small,
human-editable config the user will want to hand-edit or version
alongside their engagement notes.
"""

import os
import json
import re
import fnmatch

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SCOPE_FILE = os.path.join(BASE_DIR, "scope.json")

DEFAULT_SCOPE = {
    # Empty allow-list means "scope guard is off" — everything is
    # allowed, same as AIR's original behavior. Add entries to start
    # enforcing scope. Entries support exact matches and glob-style
    # wildcards, e.g. "*.example.com".
    "enabled": False,
    "allow": [],
    "deny": [],
}


def _load():
    if os.path.exists(SCOPE_FILE):
        try:
            with open(SCOPE_FILE, "r") as f:
                data = json.load(f)
            return {**DEFAULT_SCOPE, **data}
        except Exception:
            return dict(DEFAULT_SCOPE)
    return dict(DEFAULT_SCOPE)


def _save(scope):
    with open(SCOPE_FILE, "w") as f:
        json.dump(scope, f, indent=4)


def get_scope():
    return _load()


def set_scope(enabled=None, allow=None, deny=None):
    """Replaces whichever fields are provided; leaves the rest as-is."""
    scope = _load()
    if enabled is not None:
        scope["enabled"] = bool(enabled)
    if allow is not None:
        scope["allow"] = _clean_list(allow)
    if deny is not None:
        scope["deny"] = _clean_list(deny)
    _save(scope)
    return scope


def _clean_list(items):
    if isinstance(items, str):
        items = re.split(r"[,\n]", items)
    cleaned = []
    for item in items:
        item = (item or "").strip().lower()
        if item and item not in cleaned:
            cleaned.append(item)
    return cleaned


def _matches(target, pattern):
    target = target.lower()
    pattern = pattern.lower()
    if pattern.startswith("*."):
        # "*.example.com" matches "sub.example.com" AND "example.com"
        # itself — both are how programs commonly phrase wildcard scope.
        suffix = pattern[1:]  # ".example.com"
        return target == pattern[2:] or target.endswith(suffix)
    return fnmatch.fnmatch(target, pattern)


def check_target(target):
    """Returns (allowed: bool, reason: str).

    If scope guard is disabled, always allowed (opt-in feature —
    doesn't change behavior for anyone who hasn't configured it).
    Deny entries always win over allow entries, even if a target also
    matches an allow pattern — matching real program scope semantics
    where explicit exclusions override wildcard inclusions.
    """
    scope = _load()
    if not scope.get("enabled"):
        return True, "Scope guard is disabled."

    target = (target or "").strip().lower()
    if not target:
        return False, "No target specified."

    for pattern in scope.get("deny", []):
        if _matches(target, pattern):
            return False, f"'{target}' matches an explicit deny rule ('{pattern}')."

    allow_list = scope.get("allow", [])
    if not allow_list:
        # Enabled but nothing allow-listed yet — fail closed, since an
        # empty allow-list with the guard "on" almost certainly means
        # the user forgot to add anything yet, not that they intend to
        # allow everything.
        return False, "Scope guard is enabled but no targets are allow-listed yet."

    for pattern in allow_list:
        if _matches(target, pattern):
            return True, f"'{target}' matches allow rule '{pattern}'."

    return False, f"'{target}' doesn't match any allow-listed scope pattern."
