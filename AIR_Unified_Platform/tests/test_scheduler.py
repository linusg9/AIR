"""Tests for the schedule manager."""

import os
import sys
import time
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from scheduler import ScheduleManager


def test_add_and_list_schedule():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        sid = sm.add("example.com", ["subfinder"], 24)
        assert isinstance(sid, int) and sid > 0
        schedules = sm.list()
        assert len(schedules) == 1
        assert schedules[0]["target"] == "example.com"


def test_due_returns_overdue():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        # 0.01 hour = 36 seconds — past immediately on a slow system
        sm.add("example.com", [], 0.01)
        time.sleep(0.5)
        due = sm.due()
        assert len(due) == 1


def test_due_excludes_future_schedules():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        sm.add("example.com", [], 24)  # next run is 24h from now
        due = sm.due()
        assert len(due) == 0


def test_cancel_schedule():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        sid = sm.add("example.com", [], 24)
        assert sm.cancel(sid) is True
        assert sm.list() == []


def test_mark_ran_updates_next_run():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        sid = sm.add("example.com", [], 1)
        sm.mark_ran(sid, 1)
        sched = sm.get(sid)
        assert sched["last_run_at"] is not None
        # After running, it shouldn't be due immediately
        due = sm.due()
        assert all(d["id"] != sid for d in due)


def test_get_missing_returns_none():
    with tempfile.TemporaryDirectory() as tmp:
        sm = ScheduleManager(os.path.join(tmp, "test.db"))
        assert sm.get(999) is None
        assert sm.cancel(999) is False
