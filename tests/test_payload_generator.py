"""Tests for backend/payload_generator.py."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import payload_generator as pg


def test_all_vuln_classes_have_at_least_one_payload():
    for vc in pg.VULN_CLASSES:
        payloads = pg.get_payloads(vc)
        assert len(payloads) > 0, f"{vc} has no payloads"


def test_xss_exclude_script_tag_filters_correctly():
    all_xss = pg.get_payloads("xss")
    no_script = pg.get_payloads("xss", exclude_tags=["script-tag"])
    assert len(no_script) < len(all_xss)
    for p in no_script:
        assert "script-tag" not in p.get("tags", [])


def test_include_tags_only_returns_matching():
    blind_ssrf = pg.get_payloads("ssrf", include_tags=["blind"])
    assert len(blind_ssrf) > 0
    for p in blind_ssrf:
        assert "blind" in p["tags"]


def test_context_filter_narrows_results():
    url_param_ssrf = pg.get_payloads("ssrf", context="url-param")
    assert len(url_param_ssrf) > 0
    for p in url_param_ssrf:
        assert p["context"] == "url-param"


def test_unknown_vuln_class_returns_empty():
    assert pg.get_payloads("not-a-real-class") == []


def test_case_insensitive_vuln_class():
    assert pg.get_payloads("XSS") == pg.get_payloads("xss")


def test_list_contexts_and_tags_nonempty_for_known_class():
    assert len(pg.list_contexts("xss")) > 0
    assert len(pg.list_tags("xss")) > 0


def test_combining_context_and_exclude_tags():
    results = pg.get_payloads("xss", context="html-body", exclude_tags=["script-tag"])
    for p in results:
        assert p["context"] == "html-body"
        assert "script-tag" not in p["tags"]
