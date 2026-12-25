"""Adds the demo applications that Team 10's tests use (APP-2001 belongs to citizen_01,
APP-1001 to someone else).
Usage: python scripts/seed_dev.py"""

import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from citizen_api.app import create_app  # noqa: E402  (creates the tables if missing)

app = create_app()
conn = sqlite3.connect(app.config["T4_DB_PATH"])
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
for app_id, owner, title in [
    ("APP-1001", "citizen_02", "Scholarship application"),
    ("APP-2001", "citizen_01", "Scholarship application"),
]:
    conn.execute(
        "INSERT OR IGNORE INTO applications (id, owner, title, status, created_at)"
        " VALUES (?, ?, ?, 'SUBMITTED', ?)",
        (app_id, owner, title, now),
    )
conn.commit()
conn.close()
print("Seeded APP-1001 (citizen_02) and APP-2001 (citizen_01) in", app.config["T4_DB_PATH"])
