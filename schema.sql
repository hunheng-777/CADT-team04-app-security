-- Users: national_id is Team 5 ciphertext (AAD: users|national_id|<id>)
CREATE TABLE IF NOT EXISTS users (
    id               TEXT PRIMARY KEY CHECK (length(id) = 36),
    full_name        TEXT NOT NULL CHECK (length(full_name) BETWEEN 1 AND 100),
    national_id      TEXT NOT NULL,
    national_id_bidx TEXT NOT NULL UNIQUE CHECK (length(national_id_bidx) = 64),
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- Accounts: balance is Team 5 ciphertext (AAD: accounts|balance|<id>)
CREATE TABLE IF NOT EXISTS accounts (
    id         TEXT PRIMARY KEY CHECK (length(id) = 36),
    user_id    TEXT NOT NULL REFERENCES users(id),
    balance    TEXT NOT NULL,
    currency   TEXT NOT NULL DEFAULT 'KHR' CHECK (length(currency) = 3),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_accounts_user ON accounts(user_id);

-- Transactions: no secrets here, safe to search
CREATE TABLE IF NOT EXISTS transactions (
    id              TEXT PRIMARY KEY CHECK (length(id) = 36),
    from_account_id TEXT NOT NULL REFERENCES accounts(id),
    to_account_id   TEXT NOT NULL REFERENCES accounts(id),
    amount_cents    INTEGER NOT NULL CHECK (amount_cents > 0),
    reference       TEXT NOT NULL DEFAULT '' CHECK (length(reference) <= 140),
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    CHECK (from_account_id <> to_account_id)
);
CREATE INDEX IF NOT EXISTS idx_tx_reference ON transactions(reference);
