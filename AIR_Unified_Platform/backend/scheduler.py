"""
Persistent storage for scheduled scans (recon jobs that run on a
recurring interval). Backed by SQLite; thread-safe.
"""

import sqlite3
import os
import threading
import json

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "air_framework.db")
_lock = threading.Lock()


class ScheduleManager:
    def __init__(self, db_path=DB_PATH):
        self.db_path = db_path
        self._init()

    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=10)

    def _init(self):
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    tools TEXT,
                    interval_hours REAL NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_run_at DATETIME,
                    next_run_at DATETIME
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_schedules_next ON schedules(next_run_at)"
            )
            conn.commit()

    def add(self, target, tools, interval_hours):
        with _lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO schedules (target, tools, interval_hours, next_run_at)
                VALUES (?, ?, ?, datetime('now', ?))
                """,
                (target, json.dumps(tools or []), float(interval_hours), f"+{float(interval_hours)} hours"),
            )
            conn.commit()
            return cur.lastrowid

    def list(self):
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM schedules ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get(self, schedule_id):
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
            return dict(row) if row else None

    def cancel(self, schedule_id):
        with _lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            conn.commit()
            return cur.rowcount > 0

    def due(self):
        """Return all schedules whose next_run_at is in the past."""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= datetime('now'))"
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_ran(self, schedule_id, interval_hours):
        with _lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE schedules
                SET last_run_at = datetime('now'),
                    next_run_at = datetime('now', ?)
                WHERE id = ?
                """,
                (f"+{float(interval_hours)} hours", schedule_id),
            )
            conn.commit()
