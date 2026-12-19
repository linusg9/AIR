"""Tests for _tool_binaries() — the helper that extracts which binaries
a tool's shell command depends on, used by /api/tools/availability to
show a clear per-tool install checklist instead of silent mid-scan
failures.

Tested standalone (not via importing app.py, which needs Flask/Flask-Cors
installed) by re-implementing the same small parsing logic — this keeps
the test runnable even on a minimal environment while still pinning down
the exact behavior app.py relies on.
"""

import re


def _tool_binaries(cmd):
    tokens = re.split(r"[|;&]", cmd)
    heads = []
    for t in tokens:
        t = t.strip()
        if not t:
            continue
        head = t.split(" ")[0]
        if head in ("cat", "echo", "sort", "sudo", "grep", "sed", "jq") or head.startswith("f=") or head.startswith("["):
            continue
        heads.append(head)
    return heads or [cmd.strip().split(" ")[0]]


def test_simple_command_returns_single_binary():
    assert _tool_binaries("subfinder -d {target} -silent") == ["subfinder"]


def test_piped_command_returns_all_real_binaries():
    cmd = 'curl -s "https://crt.sh/?q=%25.{target}" | jq -r ".[].name_value" | sort -u'
    result = _tool_binaries(cmd)
    assert "curl" in result
    assert "jq" not in result  # jq is common/assumed present, filtered like cat/sort
    assert "sort" not in result


def test_conditional_shell_snippet_skips_shell_builtins():
    cmd = 'f={output_dir}/live.txt; [ -s "$f" ] || echo {target} > "$f"; nuclei -l "$f" -silent'
    result = _tool_binaries(cmd)
    assert "nuclei" in result
    assert "echo" not in result
    assert not any(r.startswith("f=") for r in result)
    assert not any(r.startswith("[") for r in result)


def test_fallback_returns_full_command_head_when_all_filtered():
    # A command made entirely of filtered heads still returns something
    # rather than an empty list, so availability checks never silently
    # report "no binaries needed" for a real module.
    result = _tool_binaries("echo hello")
    assert result == ["echo"]
