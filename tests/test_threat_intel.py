"""Tests for backend/threat_intel.py — CVE lookups.

Network access is mocked throughout: tests must never depend on
actually reaching the NVD API (slow, rate-limited, and the whole
point of the cache/fallback logic is to behave correctly when the
network is unavailable).
"""

import os
import sys
import json
import time
import tempfile
import importlib
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))


def _fresh_ti_module(tmp_dir):
    import threat_intel as ti_mod
    importlib.reload(ti_mod)
    ti_mod.CACHE_DB = os.path.join(tmp_dir, "threat_intel_cache.db")
    return ti_mod


_FAKE_NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-99999",
                "descriptions": [
                    {"lang": "en", "value": "A fake test vulnerability for unit testing."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {"baseSeverity": "HIGH", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                    ]
                },
                "published": "2024-01-01T00:00:00.000",
            }
        }
    ]
}


def test_lookup_cves_empty_keyword_returns_empty():
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)
        assert ti_mod.lookup_cves("") == []
        assert ti_mod.lookup_cves(None) == []


def test_lookup_cves_overlong_keyword_returns_empty():
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)
        assert ti_mod.lookup_cves("x" * 200) == []


def test_lookup_cves_parses_and_caches(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)

        call_count = {"n": 0}

        def fake_fetch(keyword, limit):
            call_count["n"] += 1
            return [
                {
                    "id": "CVE-2024-99999",
                    "description": "A fake test vulnerability for unit testing.",
                    "severity": "HIGH",
                    "score": 8.1,
                    "published": "2024-01-01T00:00:00.000",
                }
            ]

        monkeypatch.setattr(ti_mod, "_fetch_from_nvd", fake_fetch)

        results = ti_mod.lookup_cves("log4j")
        assert len(results) == 1
        assert results[0]["id"] == "CVE-2024-99999"
        assert call_count["n"] == 1

        # Second call within TTL should hit the cache, not the network.
        results2 = ti_mod.lookup_cves("log4j")
        assert results2 == results
        assert call_count["n"] == 1


def test_lookup_cves_network_failure_falls_back_to_empty():
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)

        with patch.object(ti_mod, "_fetch_from_nvd", side_effect=OSError("network down")):
            results = ti_mod.lookup_cves("some-product-never-cached")
            assert results == []


def test_lookup_cves_network_failure_uses_stale_cache(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)

        # Prime the cache successfully first.
        monkeypatch.setattr(
            ti_mod, "_fetch_from_nvd",
            lambda keyword, limit: [{"id": "CVE-2024-11111", "description": "d", "severity": None, "score": None, "published": ""}],
        )
        ti_mod.lookup_cves("stale-test")

        # Force the cache to look expired.
        conn = ti_mod._conn()
        conn.execute("UPDATE cve_cache SET fetched_at = 0 WHERE keyword = ?", ("stale-test",))
        conn.commit()
        conn.close()

        # Now simulate the network being down — should still return
        # the stale cached result rather than nothing.
        monkeypatch.setattr(ti_mod, "_fetch_from_nvd", lambda keyword, limit: (_ for _ in ()).throw(OSError("down")))
        results = ti_mod.lookup_cves("stale-test")
        assert len(results) == 1
        assert results[0]["id"] == "CVE-2024-11111"


def test_build_cve_context_formats_and_dedupes(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)
        monkeypatch.setattr(
            ti_mod, "_fetch_from_nvd",
            lambda keyword, limit: [
                {"id": "CVE-2024-22222", "description": "dup test", "severity": "LOW", "score": 3.0, "published": ""}
            ],
        )
        context = ti_mod.build_cve_context(["apache", "apache http server"])
        # Same CVE id from two keywords should only appear once.
        assert context.count("CVE-2024-22222") == 1


def test_build_cve_context_empty_for_no_results(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ti_mod = _fresh_ti_module(tmp)
        monkeypatch.setattr(ti_mod, "_fetch_from_nvd", lambda keyword, limit: [])
        context = ti_mod.build_cve_context(["nonexistent-thing"])
        assert context == ""
