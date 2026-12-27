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
import urllib.parse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# AIR_SCOPE_FILE lets the `air` CLI point Scope Guard at a per-run scope
# file (e.g. one that allow-lists only the target the user explicitly
# typed), so a headless run is confined to that target and its subdomains.
SCOPE_FILE = os.environ.get("AIR_SCOPE_FILE") or os.path.join(BASE_DIR, "scope.json")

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
        except Exception as e:
            # A damaged file must not silently switch the guard off.
            return {"enabled": True, "allow": [], "deny": [], "error": str(e)}
    return dict(DEFAULT_SCOPE)


def _save(scope):
    with open(SCOPE_FILE, "w") as f:
        json.dump(scope, f, indent=4)


def get_scope():
    return _load()


def set_scope(enabled=None, allow=None, deny=None):
    """Replaces whichever fields are provided; leaves the rest as-is."""
    scope = _load()
    scope.pop("error", None)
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


def _pattern(entry):
    """A scope entry as a host pattern: 'https://App.example.com/v2' and
    'app.example.com' are the same host."""
    entry = (entry or "").strip().lower()
    if "://" in entry:
        entry = entry.split("://", 1)[1]
    entry = entry.split("/")[0].split("@")[-1]
    if entry.count(":") == 1:
        entry = entry.split(":")[0]
    return entry.rstrip(".")


def _matches(target, pattern):
    target = target.lower()
    pattern = _pattern(pattern)
    if pattern.startswith("*."):
        # "*.example.com" matches "sub.example.com" AND "example.com"
        # itself — both are how programs commonly phrase wildcard scope.
        suffix = pattern[1:]  # ".example.com"
        return target == pattern[2:] or target.endswith(suffix)
    return fnmatch.fnmatch(target, pattern)


# --------------------------------------------------------------------------
# Filtering tool output. The recon chain feeds one tool's files into the next,
# so every host a tool discovers is checked here before anything probes it.
# --------------------------------------------------------------------------
_URL_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s\"'<>]+", re.I)
_HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?\.)+[a-z][a-z0-9\-]*[a-z0-9]\.?(?::\d{1,5})?$", re.I)
# Words like "main.js" look like hostnames; inside a longer line they are files.
_FILE_ENDINGS = (".js", ".css", ".json", ".xml", ".txt", ".php", ".html", ".htm",
                 ".png", ".jpg", ".jpeg", ".gif", ".svg", ".map", ".asp", ".aspx",
                 ".jsp", ".gz", ".ico", ".yml", ".yaml", ".log", ".bak")


def _host_of(value):
    value = str(value or "").strip()
    if not value:
        return ""
    try:
        if "://" in value:
            host = urllib.parse.urlsplit(value).hostname or ""
        else:
            host = value.split("/")[0].split(":")[0]
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def hosts_in(line):
    """Return (primary, all_hosts) for one line of tool output. `primary` is
    what a later tool would connect to; `all_hosts` is every host it names."""
    tokens = line.split()
    if not tokens:
        return "", []
    found = [h for h in (_host_of(u) for u in _URL_RE.findall(line)) if h]
    for token in tokens:
        if "://" in token:
            continue
        head = token.strip("[](),;").split("/")[0]
        if _HOST_RE.match(head) and (len(tokens) == 1 or
                                     not head.lower().split(":")[0].endswith(_FILE_ENDINGS)):
            found.append(_host_of(head))
    first = tokens[0].strip("[](),;")
    primary = ""
    if "://" in first or _HOST_RE.match(first.split("/")[0]):
        primary = _host_of(first)
    return primary or (found[0] if found else ""), found


def is_target_list(lines):
    """True if every line is just one URL or hostname: a list that a later
    tool will probe, as opposed to a report."""
    entries = [line.split() for line in lines if line.strip()]
    return bool(entries) and all(len(e) == 1 and hosts_in(e[0])[0] for e in entries)


def filter_lines(lines):
    """Drop lines that point outside scope. Returns (kept_lines, dropped_count).
    A line goes if it names any excluded host, or if the host it points at is
    not allow-listed. Exclusions always apply; the allow-list only when Scope
    Guard is on."""
    scope = _load()
    lines = list(lines)
    enabled = scope.get("enabled")
    deny, allow = scope.get("deny", []), scope.get("allow", [])
    if not enabled and not deny:
        return lines, 0
    kept = []
    for line in lines:
        primary, found = hosts_in(line)
        excluded = any(_matches(h, p) for h in found for p in deny)
        outside = enabled and bool(primary) and not any(_matches(primary, p) for p in allow)
        if not excluded and not outside:
            kept.append(line)
    return kept, len(lines) - len(kept)


def _url_regex(patterns):
    """One regex matching any URL whose host matches one of the patterns."""
    hosts = []
    for pattern in patterns:
        # commas would be read as a list separator by the crawler's flags
        pattern = _pattern(pattern).replace(",", "")
        prefix = ""
        if pattern.startswith("*."):
            prefix, pattern = r"(?:[^/?#@:]*\.)?", pattern[2:]
        if pattern:
            hosts.append(prefix + re.escape(pattern)
                         .replace(r"\*", r"[^/?#@:]*").replace(r"\?", r"[^/?#@:]"))
    if not hosts:
        return ""
    return (r"(?i)^[a-z]+://(?:[^/?#@]*@)?(?:" + "|".join(hosts) +
            r")\.?(?::\d+)?(?:[/?#]|$)")


def crawl_regexes():
    """(in_scope, out_of_scope) URL regexes for crawlers that follow links on
    their own. Empty strings when there is nothing to restrict."""
    scope = _load()
    in_scope = _url_regex(scope.get("allow", [])) if scope.get("enabled") else ""
    return in_scope, _url_regex(scope.get("deny", []))


def check_target(target):
    """Returns (allowed: bool, reason: str).

    If scope guard is disabled, always allowed (opt-in feature —
    doesn't change behavior for anyone who hasn't configured it).
    Deny entries always win over allow entries, even if a target also
    matches an allow pattern — matching real program scope semantics
    where explicit exclusions override wildcard inclusions. Exclusions
    apply even while the allow-list is switched off.
    """
    scope = _load()
    if scope.get("error"):
        return False, f"Scope file {SCOPE_FILE} can't be read. Fix or delete it."

    target = (target or "").strip().lower()
    for pattern in scope.get("deny", []):
        if target and _matches(target, pattern):
            return False, f"'{target}' matches an explicit deny rule ('{pattern}')."

    if not scope.get("enabled"):
        return True, "Scope guard is disabled."

    if not target:
        return False, "No target specified."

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
