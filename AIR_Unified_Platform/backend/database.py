"""
Persistent storage for completed scans (merged from the Red-Teaming
Framework project). Every completed pipeline run is saved here so the
History tab and the AI Assistant can pull past context even after a
restart, in addition to the raw .txt files kept on disk under /scans.
"""

import sqlite3
import json
import os
import threading

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "air_framework.db")

_lock = threading.Lock()


class DatabaseManager:
    def __init__(self, db_path=DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=10)

    def _init_db(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    out_dir TEXT,
                    subdomains_count INTEGER DEFAULT 0,
                    live_hosts_count INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    risk_score REAL DEFAULT 0,
                    data TEXT
                )
                """
            )
            conn.commit()

    def save_scan(self, target, summary, full_data):
        with _lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_results
                    (target, out_dir, subdomains_count, live_hosts_count, findings_count, risk_score, data)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target,
                    summary.get("out_dir", ""),
                    summary.get("subdomains_count", 0),
                    summary.get("live_hosts_count", 0),
                    summary.get("findings_count", 0),
                    summary.get("risk_score", 0),
                    json.dumps(full_data),
                ),
            )
            conn.commit()

    def list_scans(self, limit=50):
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT id, target, timestamp, subdomains_count, live_hosts_count,
                       findings_count, risk_score
                FROM scan_results ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, scan_id):
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM scan_results WHERE id = ?", (scan_id,)
            ).fetchone()
            if not row:
                return None
            result = dict(row)
            result["data"] = json.loads(result["data"]) if result.get("data") else {}
            return result
