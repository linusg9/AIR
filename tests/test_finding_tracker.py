"""Tests for the finding_tracker table added to DatabaseManager
(backend/database.py) — the bounty pipeline status/severity/notes
tracking layer.
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from database import DatabaseManager


def test_set_and_get_tracker_new_entry():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        scan_id = db.save_scan("example.com", {}, {}) or 1
        # save_scan doesn't return an id in the current implementation;
        # look it up instead.
        scans = db.list_scans()
        scan_id = scans[0]["id"]

        result = db.set_finding_tracker(scan_id, "abc123", status="pending")
        assert result["status"] == "pending"
        assert result["finding_key"] == "abc123"


def test_update_preserves_unspecified_fields():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]

        db.set_finding_tracker(scan_id, "key1", status="pending", notes="initial note")
        result = db.set_finding_tracker(scan_id, "key1", status="reported")
        assert result["status"] == "reported"
        assert result["notes"] == "initial note"  # untouched by the second call


def test_severity_override_stored():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]

        result = db.set_finding_tracker(scan_id, "key1", severity_override="critical")
        assert result["severity_override"] == "critical"


def test_get_finding_trackers_returns_all_for_scan():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]

        db.set_finding_tracker(scan_id, "key1", status="pending")
        db.set_finding_tracker(scan_id, "key2", status="duplicate")

        trackers = db.get_finding_trackers(scan_id)
        assert set(trackers.keys()) == {"key1", "key2"}
        assert trackers["key1"]["status"] == "pending"
        assert trackers["key2"]["status"] == "duplicate"


def test_get_finding_trackers_empty_for_untracked_scan():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]
        assert db.get_finding_trackers(scan_id) == {}


def test_list_tracked_findings_filters_by_status():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]

        db.set_finding_tracker(scan_id, "key1", status="reported")
        db.set_finding_tracker(scan_id, "key2", status="pending")

        reported = db.list_tracked_findings(status="reported")
        assert len(reported) == 1
        assert reported[0]["finding_key"] == "key1"
        assert reported[0]["target"] == "example.com"


def test_list_tracked_findings_no_filter_returns_all():
    with tempfile.TemporaryDirectory() as tmp:
        db = DatabaseManager(os.path.join(tmp, "test.db"))
        db.save_scan("example.com", {}, {})
        scan_id = db.list_scans()[0]["id"]

        db.set_finding_tracker(scan_id, "key1", status="reported")
        db.set_finding_tracker(scan_id, "key2", status="pending")

        all_findings = db.list_tracked_findings()
        assert len(all_findings) == 2
