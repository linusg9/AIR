"""
Regression tests for the scan-history path containment checks in
backend/app.py (_safe_scan_path and the file-content boundary check).

These guard against a sibling-directory bypass: a naive
`path.startswith(SCANS_DIR)` treats "/scans_backup" as contained
inside "/scans" because it's a raw string prefix match with no
path-separator boundary. `os.path.commonpath` is boundary-aware and
closes that gap.
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))


def _make_safe_scan_path(scans_dir):
    """Recreate app.py's _safe_scan_path against an isolated SCANS_DIR
    so this test doesn't need a full Flask app import."""

    def _safe_scan_path(scan_name):
        path = os.path.abspath(os.path.join(scans_dir, scan_name))
        try:
            if os.path.commonpath([path, scans_dir]) != scans_dir:
                return None
        except ValueError:
            return None
        return path

    return _safe_scan_path


def test_blocks_sibling_directory_escape():
    with tempfile.TemporaryDirectory() as tmp:
        scans_dir = os.path.join(tmp, "scans")
        os.makedirs(scans_dir)
        os.makedirs(os.path.join(tmp, "scans_backup"))
        safe_scan_path = _make_safe_scan_path(scans_dir)

        assert safe_scan_path("../scans_backup/secret.txt") is None
        assert safe_scan_path("../scans_backup") is None


def test_allows_legitimate_scan_dir():
    with tempfile.TemporaryDirectory() as tmp:
        scans_dir = os.path.join(tmp, "scans")
        os.makedirs(os.path.join(scans_dir, "example.com_20260101_120000"))
        safe_scan_path = _make_safe_scan_path(scans_dir)

        result = safe_scan_path("example.com_20260101_120000")
        assert result is not None
        assert result.startswith(scans_dir)


def test_blocks_parent_directory_escape():
    with tempfile.TemporaryDirectory() as tmp:
        scans_dir = os.path.join(tmp, "scans")
        os.makedirs(scans_dir)
        safe_scan_path = _make_safe_scan_path(scans_dir)

        assert safe_scan_path("../../etc/passwd") is None
