"""Give the test run its own database, pre-loaded with the bundled sample findings.

This runs before the application is imported. Values already set in the
environment win, so the suite can still be pointed at PostgreSQL.
"""

import os
import tempfile
from pathlib import Path

_db_file = Path(tempfile.mkdtemp(prefix="devsecops-tests-")) / "test.db"

os.environ.setdefault("DATABASE_URL", "sqlite:///" + _db_file.as_posix())
os.environ.setdefault("SEED_DEMO_DATA", "true")
