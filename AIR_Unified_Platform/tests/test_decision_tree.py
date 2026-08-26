"""Tests for the exploit-chain correlation engine."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from decision_tree import AttackDecisionTree


def test_no_findings_no_chains():
    dt = AttackDecisionTree()
    chains = dt.evaluate([], [], [])
    assert chains == []


def test_takeover_produces_chain():
    dt = AttackDecisionTree()
    vulns = [{"template_id": "subdomain-takeover", "severity": "HIGH"}]
    chains = dt.evaluate(["a.example.com"], ["a.example.com"], vulns)
    assert any(c["chain_id"] == "CHAIN-TAKEOVER" for c in chains)


def test_exposure_plus_ssrf_critical_chain():
    dt = AttackDecisionTree()
    vulns = [
        {"template_id": "exposed-file", "severity": "HIGH"},
        {"template_id": "ssrf", "severity": "CRITICAL"},
    ]
    chains = dt.evaluate([], [], vulns)
    assert any(c["impact"] == "CRITICAL" for c in chains)


def test_many_highs_trigger_multi_high_chain():
    dt = AttackDecisionTree()
    vulns = [{"template_id": f"v{i}", "severity": "HIGH"} for i in range(5)]
    chains = dt.evaluate([], [], vulns)
    assert any(c["chain_id"] == "CHAIN-MULTI-HIGH" for c in chains)


def test_risk_score_zero_when_empty():
    dt = AttackDecisionTree()
    assert dt.risk_score([], [], []) == 0.0


def test_risk_score_caps_at_10():
    dt = AttackDecisionTree()
    vulns = [{"template_id": "x", "severity": "CRITICAL"} for _ in range(50)]
    score = dt.risk_score([], [], vulns)
    assert 0 <= score <= 10


def test_risk_score_handles_unknown_severity():
    dt = AttackDecisionTree()
    vulns = [{"template_id": "x", "severity": "WEIRD"}]
    score = dt.risk_score([], [], vulns)
    assert score >= 0
