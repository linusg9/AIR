"""The dashboard has no login, so it must only answer its own page on this
machine, and scope exclusions must hold for every host a scan discovers."""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import app as air  # noqa: E402
import scope_guard  # noqa: E402

HERE = "http://127.0.0.1:5000"


@pytest.fixture
def client():
    return air.app.test_client()


@pytest.fixture
def scope(tmp_path, monkeypatch):
    path = tmp_path / "scope.json"
    monkeypatch.setattr(scope_guard, "SCOPE_FILE", str(path))

    def write(**rules):
        path.write_text(json.dumps({"enabled": True, **rules}))
        return path
    return write


# -- who may talk to the dashboard --------------------------------------------
@pytest.mark.parametrize("base", [HERE, "http://localhost:5000", "http://[::1]:5000"])
def test_local_page_is_served(client, base):
    assert client.get("/api/health", base_url=base).status_code == 200


@pytest.mark.parametrize("base", ["http://evil.example:5000", "http://127.0.0.1.nip.io:5000",
                                  "http://0.0.0.0:5000", "http://192.168.1.20:5000"])
def test_other_host_names_are_refused(client, base):
    # DNS rebinding and LAN access both arrive with a non-loopback Host.
    assert client.get("/api/health", base_url=base).status_code == 403


def test_other_machines_are_refused(client):
    res = client.get("/api/health", base_url=HERE, environ_overrides={"REMOTE_ADDR": "192.168.1.9"})
    assert res.status_code == 403


def test_ipv4_mapped_loopback_is_local(client):
    res = client.get("/api/health", base_url=HERE,
                     environ_overrides={"REMOTE_ADDR": "::ffff:127.0.0.1"})
    assert res.status_code == 200


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:8000",
                                    "http://localhost:5000"])
def test_cross_origin_changes_are_refused(client, origin):
    res = client.post("/api/scan/stop", base_url=HERE, headers={"Origin": origin})
    assert res.status_code == 403


def test_cross_site_reads_are_refused(client):
    res = client.get("/api/health", base_url=HERE, headers={"Sec-Fetch-Site": "cross-site"})
    assert res.status_code == 403


def test_own_page_may_change_things(client):
    res = client.post("/api/scan/stop", base_url=HERE,
                      headers={"Origin": HERE, "Sec-Fetch-Site": "same-origin"})
    assert res.status_code == 200


def test_no_cors_headers(client):
    res = client.options("/api/tools", base_url=HERE, headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "Access-Control-Allow-Origin" not in res.headers
    assert "Access-Control-Allow-Origin" not in client.get("/api/health", base_url=HERE).headers


def test_web_terminal_is_gone(client):
    assert not [r.rule for r in air.app.url_map.iter_rules() if "terminal" in r.rule]
    res = client.post("/api/terminal/run", base_url=HERE, json={"command": "id"},
                      headers={"Origin": HERE})
    assert res.status_code in (404, 405)


# -- exclusions reach every discovered host -------------------------------------
def test_excluded_host_is_never_handed_to_the_next_module(tmp_path, scope, monkeypatch):
    scope(allow=["*.example.com"], deny=["billing.example.com"])
    monkeypatch.setattr(air, "SCANS_DIR", str(tmp_path))
    out = str(tmp_path / "scan")
    os.makedirs(out)
    find = {"name": "find", "command": "printf '%s\\n' a.example.com billing.example.com "
                                       "other.test > {output_dir}/subdomains.txt"}
    probe = {"name": "probe", "command": "cat {output_dir}/subdomains.txt > {output_dir}/probed.log"}
    assert air._execute_module(find, "example.com", out, {}) == "ran"
    assert air._execute_module(probe, "example.com", out, {}) == "ran"
    with open(os.path.join(out, "probed.log")) as f:
        assert f.read().split() == ["a.example.com"]


def test_url_and_dns_lists_are_filtered(scope):
    scope(allow=["*.example.com"], deny=["billing.example.com", "*.admin.example.com"])
    lines = [
        "https://app.example.com/login\n",
        "https://billing.example.com:8443/pay\n",
        "https://x.admin.example.com/\n",
        "BILLING.example.com.\n",
        "api.example.com [A] [10.0.0.1]\n",
        "https://app.example.com [200] [Welcome] [nginx] [Node.js]\n",
        "https://cdn.thirdparty.test/lib.js\n",
        "http://10.9.9.9/\n",
    ]
    kept, dropped = scope_guard.filter_lines(lines)
    assert kept == [lines[0], lines[4], lines[5]]
    assert dropped == 5


def test_reports_are_left_alone(tmp_path, scope):
    scope(allow=["*.example.com"], deny=["billing.example.com"])
    report = "Detector Type: Slack\nRaw result: https://hooks.slack.test/services/T0/B0/x\n"
    (tmp_path / "trufflehog.txt").write_text(report)
    (tmp_path / "mylist.txt").write_text("a.example.com\nbilling.example.com\n")
    air._scrub_out_of_scope(str(tmp_path))
    assert (tmp_path / "trufflehog.txt").read_text() == report
    assert (tmp_path / "mylist.txt").read_text() == "a.example.com\n"


def test_nothing_is_filtered_without_any_rules(scope):
    scope().write_text('{"enabled": false}')
    lines = ["billing.example.com\n", "anything.test\n"]
    assert scope_guard.filter_lines(lines) == (lines, 0)
    assert air._katana_scope_args() == ""


def test_exclusions_apply_with_the_allow_list_off(scope):
    path = scope()
    path.write_text(json.dumps({"enabled": False, "deny": ["https://Billing.example.com/pay"]}))
    lines = ["billing.example.com\n", "anything.test\n"]
    assert scope_guard.filter_lines(lines) == ([lines[1]], 1)
    assert scope_guard.check_target("billing.example.com")[0] is False
    assert scope_guard.check_target("anything.test")[0] is True
    args = air._katana_scope_args()
    assert "-cos " in args and "-cs " not in args


def test_crawler_gets_the_same_rules(scope):
    scope(allow=["*.example.com"], deny=["billing.example.com"])
    in_scope, out_of_scope = (__import__("re").compile(r) for r in scope_guard.crawl_regexes())
    assert in_scope.match("https://app.example.com/x")
    assert not in_scope.match("https://example.com.evil.test/")
    assert not in_scope.match("https://evil.test/?u=https://app.example.com")
    assert out_of_scope.match("https://user@billing.example.com:8443/")
    assert not out_of_scope.match("https://app.example.com/billing.example.com")
    args = air._katana_scope_args()
    assert "-cs " in args and "-cos " in args
    command = next(t for t in air.load_tools() if t["name"] == "URL Collection")["command"]
    assert "{katana_scope}" in command
    needed = air._candidate_binaries(air.substitute_placeholders(command, "example.com", "/tmp/x", {}))
    assert needed == air._tool_binaries(command)


def test_damaged_scope_file_blocks_instead_of_allowing(scope):
    scope().write_text("{not json")
    allowed, reason = scope_guard.check_target("example.com")
    assert not allowed and "can't be read" in reason
