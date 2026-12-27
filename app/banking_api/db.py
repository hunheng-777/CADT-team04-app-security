"""SQLite access for the Banking API. Every query uses ? placeholders (parameterized)."""

import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id          TEXT PRIMARY KEY,             -- UUID, also the record_id in T5's AAD (never change it)
    owner       TEXT NOT NULL,                -- 'sub' claim from the T1 token
    account_no  TEXT NOT NULL UNIQUE,         -- 12 digits
    currency    TEXT NOT NULL CHECK (currency IN ('USD','KHR')),
    balance_enc TEXT NOT NULL,                -- ciphertext from T5 (table=accounts, column=balance)
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id           TEXT PRIMARY KEY,
    account_id   TEXT NOT NULL REFERENCES accounts(id),
    kind         TEXT NOT NULL CHECK (kind IN ('debit','credit','adjustment')),
    amount       TEXT NOT NULL,
    counterparty TEXT NOT NULL DEFAULT '',
    memo         TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_accounts_owner ON accounts(owner);
CREATE INDEX IF NOT EXISTS idx_tx_account ON transactions(account_id);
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
        conn = sqlite3.connect(
            current_app.config["T4_DB_PATH"], isolation_level=None
        )  # we control BEGIN/COMMIT
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()
