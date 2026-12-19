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

    # ----------------------------------------------------------------
    # Bounty pipeline tracker: per-finding status/severity/notes.
    #
    # Findings themselves live inside scan_results.data (a JSON blob),
    # not as individual rows — a scan is re-parsed from raw tool output
    # each time, so finding identity isn't a stable row id. Instead we
    # key tracker state on (scan_id, finding_key), where finding_key is
    # a stable hash of the finding's host + template_id, computed the
    # same way on every read so it survives a scan being re-viewed.
    # ----------------------------------------------------------------
    def _init_tracker_table(self, conn):
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS finding_tracker (
                scan_id INTEGER NOT NULL,
                finding_key TEXT NOT NULL,
                status TEXT DEFAULT 'new',
                severity_override TEXT,
                notes TEXT DEFAULT '',
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (scan_id, finding_key)
            )
            """
        )

    def set_finding_tracker(self, scan_id, finding_key, status=None, severity_override=None, notes=None):
        """Upserts whichever fields are provided; leaves the rest as-is
        on an existing row. Returns the resulting row as a dict.
        """
        with _lock, self._connect() as conn:
            self._init_tracker_table(conn)
            existing = conn.execute(
                "SELECT * FROM finding_tracker WHERE scan_id=? AND finding_key=?",
                (scan_id, finding_key),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """INSERT INTO finding_tracker
                       (scan_id, finding_key, status, severity_override, notes)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        scan_id, finding_key,
                        status or "new",
                        severity_override,
                        notes or "",
                    ),
                )
            else:
                conn.execute(
                    """UPDATE finding_tracker SET
                        status = COALESCE(?, status),
                        severity_override = COALESCE(?, severity_override),
                        notes = COALESCE(?, notes),
                        updated_at = CURRENT_TIMESTAMP
                       WHERE scan_id=? AND finding_key=?""",
                    (status, severity_override, notes, scan_id, finding_key),
                )
            conn.commit()
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM finding_tracker WHERE scan_id=? AND finding_key=?",
                (scan_id, finding_key),
            ).fetchone()
            return dict(row) if row else None

    def get_finding_trackers(self, scan_id):
        """Returns {finding_key: {status, severity_override, notes, updated_at}}
        for every tracked finding in a scan.
        """
        with self._connect() as conn:
            self._init_tracker_table(conn)
            conn.commit()
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM finding_tracker WHERE scan_id=?", (scan_id,)
            ).fetchall()
            return {r["finding_key"]: dict(r) for r in rows}

    def list_tracked_findings(self, status=None, limit=200):
        """Cross-scan view for a 'pipeline' page: every finding that has
        ever been tagged, optionally filtered by status.
        """
        with self._connect() as conn:
            self._init_tracker_table(conn)
            conn.commit()
            conn.row_factory = sqlite3.Row
            if status:
                rows = conn.execute(
                    """SELECT ft.*, sr.target FROM finding_tracker ft
                       JOIN scan_results sr ON sr.id = ft.scan_id
                       WHERE ft.status = ? ORDER BY ft.updated_at DESC LIMIT ?""",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT ft.*, sr.target FROM finding_tracker ft
                       JOIN scan_results sr ON sr.id = ft.scan_id
                       ORDER BY ft.updated_at DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
