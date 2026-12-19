"""Tests for report generation."""

import os
import sys
import json

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from reports import render_html, render_markdown, render_json, render_csv, render_finding_submission


SCAN = {
    "id": 7,
    "target": "example.com",
    "timestamp": "2026-08-25 12:00:00",
    "subdomains_count": 12,
    "live_hosts_count": 4,
    "findings_count": 3,
    "risk_score": 7.5,
    "data": {
        "subdomains": ["a.example.com", "b.example.com"],
        "live_hosts": ["https://a.example.com"],
        "vulnerabilities": [
            {"target": "a.example.com", "template_id": "exposed-file",
             "severity": "HIGH", "info": ".env file exposed"},
            {"target": "b.example.com", "template_id": "subdomain-takeover",
             "severity": "HIGH", "info": "Dangling DNS"},
            {"target": "a.example.com", "template_id": "cve-2024-9999",
             "severity": "CRITICAL", "info": "RCE in /admin"},
        ],
        "exploit_chains": [
            {"chain_id": "CHAIN-X", "title": "Takeover + RCE", "impact": "CRITICAL",
             "steps": ["step 1", "step 2"], "mitre_technique": "T1190",
             "remediation": "Patch immediately."},
        ],
    },
}


def test_html_contains_target():
    html = render_html(SCAN)
    assert "example.com" in html
    assert "CHAIN-X" in html
    assert "T1190" in html


def test_html_escapes_xss_in_target():
    evil = dict(SCAN)
    evil["target"] = "<script>alert(1)</script>"
    html = render_html(evil)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_html_includes_kpi_row():
    html = render_html(SCAN)
    assert "12" in html  # subdomains
    assert "7.5" in html  # risk score


def test_markdown_contains_sections():
    md = render_markdown(SCAN)
    assert "# AIR Recon Report" in md
    assert "## Exploit Chains" in md
    assert "## Findings" in md


def test_markdown_includes_chain_remediation():
    md = render_markdown(SCAN)
    assert "Patch immediately" in md


def test_json_serializable():
    j = render_json(SCAN)
    parsed = json.loads(j)
    assert parsed["target"] == "example.com"
    assert len(parsed["data"]["vulnerabilities"]) == 3


def test_csv_has_findings():
    csv = render_csv(SCAN)
    assert "severity" in csv
    assert "exposed-file" in csv
    # critical comes first (sorted)
    crit_pos = csv.find("CRITICAL")
    high_pos = csv.find("HIGH")
    assert crit_pos < high_pos


def test_empty_scan_renders():
    empty = {"id": 0, "target": "x", "timestamp": "", "data": {}}
    html = render_html(empty)
    assert "AIR Recon Report" in html
    md = render_markdown(empty)
    assert "No correlated chains" in md


def test_finding_submission_includes_key_sections():
    finding = {
        "template_id": "exposed-git",
        "host": "target.example.com",
        "matched": "https://target.example.com/.git/config",
        "info": "Publicly accessible .git directory.",
        "remediation": "Remove the .git directory from the public web root.",
    }
    writeup = render_finding_submission("example.com", finding, "high")
    assert "exposed-git" in writeup
    assert "HIGH" in writeup
    assert "target.example.com" in writeup
    assert "Steps to Reproduce" in writeup
    assert "Suggested Remediation" in writeup
    assert "Remove the .git directory" in writeup


def test_finding_submission_includes_notes_when_present():
    finding = {"template_id": "test-finding", "host": "x.com"}
    writeup = render_finding_submission("x.com", finding, "low", notes="internal tester note")
    assert "internal tester note" in writeup
    assert "Tester Notes" in writeup


def test_finding_submission_omits_notes_section_when_empty():
    finding = {"template_id": "test-finding", "host": "x.com"}
    writeup = render_finding_submission("x.com", finding, "low", notes="")
    assert "Tester Notes" not in writeup


def test_finding_submission_handles_missing_fields_gracefully():
    writeup = render_finding_submission("x.com", {}, "info")
    assert "Untitled finding" in writeup
    assert "INFO" in writeup
