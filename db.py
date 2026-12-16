"""db.py - SQLite connection helper + seed script.
All queries use ? placeholders (parameterized). Never build SQL with f-strings.
"""
import os
import sqlite3
import uuid
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

DATABASE_PATH = os.environ.get("DATABASE_PATH", "data/digitalgov.db")
SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def get_connection():
    """Open a connection with safe settings."""
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    # isolation_level=None -> we control BEGIN/COMMIT ourselves (atomic transfers)
    conn = sqlite3.connect(DATABASE_PATH, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")   # SQLite ignores FKs unless enabled
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db():
    """Create tables from schema.sql."""
    conn = get_connection()
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    finally:
        conn.close()


def seed():
    """Insert demo users/accounts. Sensitive fields go through Team 5 first."""
    # Imported here so init_db() works even before crypto_client.py exists
    import crypto_client as cc

    demo = [
        ("Sok Dara",     "012345678", 500_000_00),   # 500,000.00 in cents
        ("Chan Sreymom", "087654321", 250_000_00),
    ]
    conn = get_connection()
    try:
        for full_name, national_id, balance_cents in demo:
            bidx = cc.blind_index("users", "national_id", national_id)
            exists = conn.execute(
                "SELECT 1 FROM users WHERE national_id_bidx = ?", (bidx,)
            ).fetchone()
            if exists:
                continue                      # already seeded

            user_id = str(uuid.uuid4())       # UUID BEFORE insert (AAD needs it)
            account_id = str(uuid.uuid4())
            enc_nid = cc.encrypt("users", "national_id", user_id, national_id)
            enc_bal = cc.encrypt("accounts", "balance", account_id, str(balance_cents))

            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO users (id, full_name, national_id, national_id_bidx) "
                "VALUES (?, ?, ?, ?)",
                (user_id, full_name, enc_nid, bidx),
            )
            conn.execute(
                "INSERT INTO accounts (id, user_id, balance) VALUES (?, ?, ?)",
                (account_id, user_id, enc_bal),
            )
            conn.execute("COMMIT")
            print(f"seeded {full_name}: user_id={user_id} account_id={account_id}")
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print("schema OK ->", DATABASE_PATH)
