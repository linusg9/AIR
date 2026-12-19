"""Tests for the local knowledge base (backend/knowledge_base.py).

These deliberately avoid depending on chromadb being installed —
CI and constrained dev machines may only have the stdlib fallback
available, and that fallback is exactly what needs to be correct.
"""

import os
import sys
import shutil
import tempfile
import importlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))


def _fresh_kb_module(tmp_store_dir):
    """Import knowledge_base with an isolated storage directory so
    tests don't pollute (or depend on) the real project's data.
    """
    import knowledge_base as kb_mod
    importlib.reload(kb_mod)
    kb_mod.STORE_DIR = tmp_store_dir
    kb_mod.FALLBACK_DB = os.path.join(tmp_store_dir, "knowledge_fallback.db")
    kb_mod._kb_instance = None
    return kb_mod


def test_search_returns_relevant_seed_document():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        kb = kb_mod.KnowledgeBase()
        results = kb.search("subdomain takeover CNAME", top_k=3)
        assert len(results) > 0
        titles = [r["title"] for r in results]
        assert any("takeover" in t.lower() for t in titles)


def test_search_empty_query_returns_empty_list():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        kb = kb_mod.KnowledgeBase()
        assert kb.search("") == []
        assert kb.search(None) == []


def test_search_no_match_returns_empty_list():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        kb = kb_mod.KnowledgeBase()
        results = kb.search("zzz_no_such_topic_qqq_xyz123", top_k=3)
        assert results == []


def test_add_document_is_searchable():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        kb = kb_mod.KnowledgeBase()
        kb.add_document(
            doc_id="custom-test-doc",
            title="Custom widget bypass",
            tags=["widget", "bypass"],
            body="A very specific custom widget authentication bypass technique.",
        )
        results = kb.search("widget authentication bypass", top_k=5)
        assert any("Custom widget bypass" == r["title"] for r in results)


def test_build_knowledge_context_formats_as_text():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        context = kb_mod.build_knowledge_context("SSRF cloud metadata", top_k=2)
        assert isinstance(context, str)
        assert "SSRF" in context or "ssrf" in context.lower()


def test_build_knowledge_context_empty_for_no_match():
    with tempfile.TemporaryDirectory() as tmp:
        kb_mod = _fresh_kb_module(tmp)
        context = kb_mod.build_knowledge_context("zzz_no_such_topic_qqq_xyz123")
        assert context == ""
