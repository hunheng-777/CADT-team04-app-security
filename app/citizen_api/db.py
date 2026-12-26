"""SQLite access for the Citizen API. Every query uses ? placeholders (parameterized)."""

import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS citizens (
    id               TEXT PRIMARY KEY,        -- UUID, also the record_id in T5's AAD (never change it)
    username         TEXT NOT NULL UNIQUE,    -- 'sub' claim from the T1 token
    full_name        TEXT NOT NULL,
    email            TEXT NOT NULL,
    national_id_enc  TEXT NOT NULL,           -- ciphertext from T5 (table=citizens, column=national_id)
    national_id_bidx TEXT NOT NULL UNIQUE,    -- T5 blind index, used for searching
    created_at       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
    id         TEXT PRIMARY KEY,              -- e.g. APP-2001
    owner      TEXT NOT NULL,                 -- 'sub' of the citizen who owns it (BOLA check)
    title      TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'SUBMITTED',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_apps_owner ON applications(owner);
"""  # noqa: E501


def init_app(app):
    path = Path(app.config["T4_DB_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.close()
    app.teardown_appcontext(_close)


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["T4_DB_PATH"], isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()
