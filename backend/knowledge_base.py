"""
Local knowledge base for grounding the AI co-pilot in real security
reference material instead of letting a small local model guess from
memory (which is where hallucinated exploit steps and fake CVEs come
from).

Design goals, specific to running on constrained hardware:

  1. Retrieval happens BEFORE the model is called, and the results are
     injected into the system prompt as plain text. We do NOT rely on
     the model deciding to "call a tool" — small local models are
     unreliable at that (see agentic tool-calling failures with 1-3B
     models), so pre-retrieval is the robust choice regardless of
     which model is configured.

  2. If `chromadb` + an embedding backend are installed, we use real
     semantic search. If not (e.g. a minimal install, or install
     failed on a constrained machine), we transparently fall back to
     a pure-stdlib keyword overlap search over the same documents.
     Either way, callers get a list of (score, doc) results and never
     need to know which backend served them.

  3. All content in SEED_DOCUMENTS below is written in this project's
     own words as short reference summaries — not copied from any
     external source — precisely so it's safe to ship and safe to
     retrieve into a chat context without any copyright concern.
"""

import os
import re
import json
import sqlite3
from collections import Counter
from typing import List, Dict, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STORE_DIR = os.path.join(BASE_DIR, "knowledge_store")
FALLBACK_DB = os.path.join(STORE_DIR, "knowledge_fallback.db")

_STOPWORDS = {
    "the", "a", "an", "is", "are", "of", "to", "in", "on", "for", "and",
    "or", "it", "this", "that", "with", "as", "be", "by", "at", "from",
}


def _tokenize(text: str) -> List[str]:
    words = re.findall(r"[a-z0-9]+", (text or "").lower())
    return [w for w in words if w not in _STOPWORDS and len(w) > 2]


# ---------------------------------------------------------------------------
# Seed reference material — short, original summaries covering common
# recon/web-vuln classes AIR's tool pipeline surfaces. Expand this list
# freely; each entry just needs an id, a title, tags for filtering, and
# body text.
# ---------------------------------------------------------------------------
SEED_DOCUMENTS = [
    {
        "id": "subdomain-takeover",
        "title": "Subdomain takeover",
        "tags": ["subdomain", "takeover", "dns", "cname"],
        "body": (
            "A subdomain takeover happens when a DNS record (usually a CNAME) "
            "still points at a third-party service the target no longer owns "
            "a resource on — an unclaimed S3 bucket, a deleted Heroku app, an "
            "expired GitHub Pages site, etc. An attacker claims that resource "
            "on the third-party service and content now serves from the "
            "target's own subdomain. Verification means confirming the "
            "service actually returns a 'not claimed' style response, not "
            "just that the CNAME resolves. Impact ranges from defacement to "
            "session/cookie theft if the subdomain shares a parent-domain "
            "cookie scope with sensitive apps. Tools like Subzy or "
            "can-i-take-over-xyz's fingerprint list are the standard way to "
            "confirm before reporting."
        ),
    },
    {
        "id": "exposed-git",
        "title": "Exposed .git directory",
        "tags": ["git", "source-disclosure", "exposure"],
        "body": (
            "A publicly reachable /.git/ directory on a web server usually "
            "means the deployment process copied the whole working tree, "
            "including version history, instead of just the built output. "
            "An attacker can reconstruct the full repository (git-dumper or "
            "similar), which frequently reveals hardcoded credentials, "
            "internal API endpoints, or business logic never meant to be "
            "public. This is a source-code-disclosure finding, not just an "
            "info leak — its real severity depends entirely on what's in "
            "the history, so pulling the dump is part of triage, not "
            "optional."
        ),
    },
    {
        "id": "ssrf-basics",
        "title": "Server-Side Request Forgery (SSRF)",
        "tags": ["ssrf", "cloud-metadata", "internal-network"],
        "body": (
            "SSRF lets an attacker make the server issue requests on their "
            "behalf, typically via a parameter that accepts a URL (webhooks, "
            "image-fetch-from-url, PDF-render-from-url features are common "
            "sources). The highest-impact variant targets cloud metadata "
            "endpoints (e.g. 169.254.169.254 on AWS/GCP/Azure) to steal "
            "instance credentials, which can then pivot into full cloud "
            "account compromise. Blind SSRF (no response body returned) is "
            "still exploitable via out-of-band callbacks (DNS/HTTP "
            "interactsh-style). Chained with an internal-only admin panel, "
            "SSRF often turns 'this server can reach an internal service' "
            "into full internal network access from the outside."
        ),
    },
    {
        "id": "idor",
        "title": "Insecure Direct Object Reference (IDOR)",
        "tags": ["idor", "authorization", "broken-access-control"],
        "body": (
            "IDOR happens when an application exposes a direct reference "
            "(an ID, filename, or key) to an internal object and only "
            "checks that the request is authenticated, not that the "
            "authenticated user is authorized for that specific object. "
            "Sequential numeric IDs make it trivial to enumerate; UUIDs "
            "reduce guessability but don't fix the underlying missing "
            "authorization check. Testing means creating two accounts and "
            "checking every endpoint that takes an ID (order numbers, "
            "invoice numbers, message IDs, profile IDs) for cross-account "
            "access, not just the obvious ones."
        ),
    },
    {
        "id": "reflected-vs-stored-xss",
        "title": "Reflected vs. stored XSS",
        "tags": ["xss", "injection", "csp"],
        "body": (
            "Reflected XSS requires a victim to click a crafted link; the "
            "payload lives in the request and is echoed back unsanitized. "
            "Stored XSS persists the payload server-side (a comment field, "
            "a profile bio) so it fires for every subsequent viewer without "
            "any link needed — generally treated as materially higher "
            "severity for that reason. A Content-Security-Policy header "
            "that blocks inline scripts and unsafe-eval meaningfully raises "
            "the bar even when an injection point exists, so its absence or "
            "a permissive policy (unsafe-inline, wildcard script-src) is "
            "itself worth flagging alongside any confirmed XSS."
        ),
    },
    {
        "id": "jwt-common-flaws",
        "title": "Common JWT implementation flaws",
        "tags": ["jwt", "authentication", "token"],
        "body": (
            "Frequent JWT issues: accepting 'alg: none' and skipping "
            "signature verification entirely; accepting an RS256 token "
            "re-signed as HS256 using the public key as the HMAC secret "
            "(the classic algorithm-confusion attack); no expiry "
            "(exp) validation letting stolen tokens live forever; and "
            "storing sensitive data unencrypted in the payload since JWTs "
            "are base64-encoded, not encrypted, and trivially decodable by "
            "anyone holding the token. Confirming the signing algorithm the "
            "server actually enforces (not just what the header claims) is "
            "the first step before trying any of these bypasses."
        ),
    },
    {
        "id": "cors-misconfig",
        "title": "CORS misconfiguration",
        "tags": ["cors", "cross-origin", "credentials"],
        "body": (
            "A CORS policy that reflects the Origin header back verbatim "
            "combined with Access-Control-Allow-Credentials: true lets any "
            "arbitrary website read authenticated responses on behalf of a "
            "logged-in victim — effectively bypassing the same-origin "
            "policy for that endpoint. A wildcard (*) origin is safe only "
            "when credentials are NOT allowed; the dangerous combination is "
            "specifically reflect-origin plus allow-credentials. Testing "
            "means sending an arbitrary/attacker-controlled Origin header "
            "and checking whether it's echoed back with credentials "
            "allowed, not just whether CORS headers are present at all."
        ),
    },
    {
        "id": "rate-limiting-gaps",
        "title": "Missing or bypassable rate limiting",
        "tags": ["rate-limit", "brute-force", "account-takeover"],
        "body": (
            "Missing rate limiting on login, OTP verification, or password "
            "reset endpoints enables brute force and credential stuffing. "
            "Even when a rate limit exists, common bypasses include "
            "rotating the X-Forwarded-For header (if the app trusts it for "
            "client-IP identification), varying case or trailing whitespace "
            "in the endpoint path, or using a different but equivalent "
            "request method/content-type the rate limiter doesn't account "
            "for. Reporting this well means demonstrating an actual bypass, "
            "not just noting the absence of a header."
        ),
    },
]


def _fallback_conn():
    os.makedirs(STORE_DIR, exist_ok=True)
    conn = sqlite3.connect(FALLBACK_DB)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY,
            title TEXT,
            tags TEXT,
            body TEXT
        )"""
    )
    return conn


def _try_import_chroma():
    try:
        import chromadb  # noqa: F401
        from chromadb.utils import embedding_functions  # noqa: F401
        return True
    except Exception:
        return False


class KnowledgeBase:
    """Retrieval-only knowledge store. Call `search()` to get relevant
    snippets for injection into the AI's system prompt.
    """

    def __init__(self):
        self._chroma_available = _try_import_chroma()
        self._collection = None
        if self._chroma_available:
            try:
                self._init_chroma()
            except Exception:
                # Any failure (e.g. embedding model download blocked by
                # no network, or OOM on a constrained machine) — fall
                # back to keyword search rather than crash the app.
                self._chroma_available = False
        if not self._chroma_available:
            self._init_fallback()

    # -- chromadb backend ---------------------------------------------
    def _init_chroma(self):
        import chromadb
        from chromadb.utils import embedding_functions

        os.makedirs(STORE_DIR, exist_ok=True)
        client = chromadb.PersistentClient(path=STORE_DIR)
        # all-MiniLM-L6-v2 is small (~80MB) and CPU-friendly — a
        # reasonable choice on constrained hardware. If the model can't
        # be fetched/loaded, __init__ catches the exception above and
        # falls back to keyword search.
        ef = embedding_functions.DefaultEmbeddingFunction()
        self._collection = client.get_or_create_collection(
            name="air_knowledge", embedding_function=ef
        )
        if self._collection.count() == 0:
            self._collection.add(
                ids=[d["id"] for d in SEED_DOCUMENTS],
                documents=[d["body"] for d in SEED_DOCUMENTS],
                metadatas=[
                    {"title": d["title"], "tags": ",".join(d["tags"])}
                    for d in SEED_DOCUMENTS
                ],
            )

    # -- pure-stdlib fallback -------------------------------------------
    def _init_fallback(self):
        conn = _fallback_conn()
        count = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO documents (id, title, tags, body) VALUES (?,?,?,?)",
                [
                    (d["id"], d["title"], ",".join(d["tags"]), d["body"])
                    for d in SEED_DOCUMENTS
                ],
            )
            conn.commit()
        conn.close()

    def add_document(self, doc_id: str, title: str, tags: List[str], body: str):
        """Add or update a document. Works with either backend."""
        if self._chroma_available and self._collection is not None:
            self._collection.upsert(
                ids=[doc_id],
                documents=[body],
                metadatas=[{"title": title, "tags": ",".join(tags)}],
            )
        else:
            conn = _fallback_conn()
            conn.execute(
                "INSERT OR REPLACE INTO documents (id, title, tags, body) VALUES (?,?,?,?)",
                (doc_id, title, ",".join(tags), body),
            )
            conn.commit()
            conn.close()

    def search(self, query: str, top_k: int = 3) -> List[Dict]:
        """Returns up to top_k {title, body, score} dicts, best first."""
        query = (query or "").strip()
        if not query:
            return []
        if self._chroma_available and self._collection is not None:
            return self._search_chroma(query, top_k)
        return self._search_fallback(query, top_k)

    def _search_chroma(self, query, top_k):
        try:
            res = self._collection.query(query_texts=[query], n_results=top_k)
        except Exception:
            return self._search_fallback(query, top_k)
        out = []
        docs = res.get("documents", [[]])[0]
        metas = res.get("metadatas", [[]])[0]
        dists = res.get("distances", [[]])[0] if res.get("distances") else [None] * len(docs)
        for doc, meta, dist in zip(docs, metas, dists):
            out.append({
                "title": meta.get("title", ""),
                "body": doc,
                "score": (1 - dist) if dist is not None else None,
            })
        return out

    def _search_fallback(self, query, top_k):
        """Simple token-overlap scoring — no ML dependency required.
        Not semantic search, but good enough for short, keyword-rich
        security terms (which is most of what recon findings look like:
        'subdomain takeover', 'exposed .git', 'ssrf', etc.).
        """
        conn = _fallback_conn()
        rows = conn.execute("SELECT title, tags, body FROM documents").fetchall()
        conn.close()

        q_tokens = Counter(_tokenize(query))
        scored = []
        for title, tags, body in rows:
            doc_tokens = _tokenize(title) + _tokenize(tags) * 2 + _tokenize(body)
            doc_counter = Counter(doc_tokens)
            overlap = sum(min(q_tokens[t], doc_counter[t]) for t in q_tokens)
            if overlap > 0:
                scored.append((overlap, title, body))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {"title": t, "body": b, "score": s}
            for s, t, b in scored[:top_k]
        ]

    def backend_name(self) -> str:
        return "chromadb (semantic)" if self._chroma_available else "keyword fallback"


_kb_instance: Optional[KnowledgeBase] = None


def get_knowledge_base() -> KnowledgeBase:
    global _kb_instance
    if _kb_instance is None:
        _kb_instance = KnowledgeBase()
    return _kb_instance


def build_knowledge_context(query: str, top_k: int = 3) -> str:
    """Convenience helper: run a search and format results as a plain
    text block ready to drop into a system prompt. Returns "" if
    nothing relevant was found, so callers can skip the section
    entirely rather than injecting an empty header.
    """
    kb = get_knowledge_base()
    results = kb.search(query, top_k=top_k)
    if not results:
        return ""
    lines = []
    for r in results:
        lines.append(f"- {r['title']}: {r['body']}")
    return "\n".join(lines)
