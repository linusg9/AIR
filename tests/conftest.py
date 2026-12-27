"""pytest configuration — ensure repo root is on sys.path, and keep every test
away from the real config, database and scope files."""

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_DATA = tempfile.mkdtemp(prefix="air-tests-")
for _var, _name in (("AIR_CONFIG", "config.json"), ("AIR_DB", "air.db"), ("AIR_SCANS_DIR", "scans"),
                    ("AIR_TI_CACHE", "ti.db"), ("AIR_KNOWLEDGE_DIR", "knowledge"),
                    ("AIR_BACKUPS_DIR", "backups"), ("AIR_CHANGELOG", "changelog.json"),
                    ("AIR_SCOPE_FILE", "scope.json")):
    os.environ[_var] = os.path.join(_DATA, _name)
