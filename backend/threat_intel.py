"""
CVE lookups against the free NVD (National Vulnerability Database) API,
cached locally so the AI co-pilot can ground answers in real CVE data
instead of inventing plausible-sounding CVE IDs.

Design notes:

  - NVD's public API is free and keyless, but rate-limited (roughly
    5 requests / 30s without a key). We cache aggressively in a local
    sqlite file, so repeated questions about the same keyword/product
    don't re-hit the network, and the app degrades to "cached data
    only" rather than failing if the network call times out or is
    unavailable (e.g. air-gapped assessment environment).

  - This module never blocks the main request thread indefinitely — a
    short timeout is enforced on every network call.

  - CVE IDs are never fabricated. If the cache is empty and the network
    call fails, `lookup_cves` returns an empty list and the caller
    (jarvis.py's context builder) simply omits the section, rather
    than the model being handed nothing and asked to guess.
"""

import os
import json
import time
import sqlite3
import urllib.request
import urllib.parse
from typing import List, Dict, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DB = os.path.join(BASE_DIR, "threat_intel_cache.db")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_SECONDS = 24 * 3600  # a day is plenty fresh for CVE metadata
REQUEST_TIMEOUT = 2  # seconds — kept short since this runs synchronously before every chat reply; a slow/unreachable NVD API must never make the whole AI response feel "stuck"


def _conn():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS cve_cache (
            keyword TEXT PRIMARY KEY,
            fetched_at INTEGER,
            results_json TEXT
        )"""
    )
    return conn


def _cache_get(keyword: str) -> Optional[List[Dict]]:
    conn = _conn()
    row = conn.execute(
        "SELECT fetched_at, results_json FROM cve_cache WHERE keyword = ?",
        (keyword.lower(),),
    ).fetchone()
    conn.close()
    if not row:
        return None
    fetched_at, results_json = row
    if time.time() - fetched_at > CACHE_TTL_SECONDS:
        return None
    try:
        return json.loads(results_json)
    except json.JSONDecodeError:
        return None


def _cache_set(keyword: str, results: List[Dict]):
    conn = _conn()
    conn.execute(
        "INSERT OR REPLACE INTO cve_cache (keyword, fetched_at, results_json) VALUES (?,?,?)",
        (keyword.lower(), int(time.time()), json.dumps(results)),
    )
    conn.commit()
    conn.close()


def _fetch_from_nvd(keyword: str, limit: int) -> List[Dict]:
    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": limit,
    })
    url = f"{NVD_API_URL}?{params}"
    req = urllib.request.Request(url, headers={"User-Agent": "AIR-Unified-Platform"})
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        severity = None
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss = metrics[key][0].get("cvssData", {})
                severity = metrics[key][0].get("baseSeverity") or cvss.get("baseSeverity")
                score = cvss.get("baseScore")
                break
        results.append({
            "id": cve_id,
            "description": desc[:400],
            "severity": severity,
            "score": score,
            "published": cve.get("published", ""),
        })
    return results


def lookup_cves(keyword: str, limit: int = 5) -> List[Dict]:
    """Returns cached or freshly-fetched CVE entries for a keyword
    (e.g. a detected tech stack name, a template_id fragment like
    'CVE-2021' stripped, or a product name from a Nuclei finding).

    Never raises — network or parsing failures just return an empty
    list (or stale cache if available) so the calling context-builder
    can safely skip the section.
    """
    keyword = (keyword or "").strip()
    if not keyword or len(keyword) > 100:
        return []

    cached = _cache_get(keyword)
    if cached is not None:
        return cached[:limit]

    try:
        results = _fetch_from_nvd(keyword, limit)
    except Exception:
        # Network unavailable, rate-limited, or malformed response.
        # Fall back to whatever's in the cache even if stale, rather
        # than nothing.
        conn = _conn()
        row = conn.execute(
            "SELECT results_json FROM cve_cache WHERE keyword = ?",
            (keyword.lower(),),
        ).fetchone()
        conn.close()
        if row:
            try:
                return json.loads(row[0])[:limit]
            except json.JSONDecodeError:
                return []
        return []

    _cache_set(keyword, results)
    return results[:limit]


def build_cve_context(keywords: List[str], limit_per_keyword: int = 3) -> str:
    """Convenience helper for jarvis.py's context builder. Looks up a
    small set of keywords (e.g. distinct template_id product names
    from the current scan's findings) and formats results as plain
    text, or "" if nothing was found for any of them.
    """
    lines = []
    seen_ids = set()
    for kw in keywords[:2]:  # cap how many network/cache lookups one message can trigger — this runs synchronously before every chat reply, so keep it small
        for cve in lookup_cves(kw, limit=limit_per_keyword):
            if not cve.get("id") or cve["id"] in seen_ids:
                continue
            seen_ids.add(cve["id"])
            sev = f" [{cve['severity']}]" if cve.get("severity") else ""
            lines.append(f"- {cve['id']}{sev}: {cve['description']}")
    return "\n".join(lines)
