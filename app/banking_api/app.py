"""Banking API (port 5001). Owner: Member 2."""

import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from typing import Literal

from flask import Flask, g, jsonify
from pydantic import BaseModel, ConfigDict, Field

from common import config
from common import crypto_client as crypto
from common.auth import require_auth
from common.logs import log_event
from common.responses import ApiError
from common.security import ApiRequestHandler, harden, looks_like_sqli
from common.validation import parse_json, parse_query

from . import db

ACCOUNT_NO = r"^[0-9]{12}$"
MEMO = r"^[^\x00-\x1f\x7f]{0,100}$"  # free text, but no control characters
MAX_ACCOUNTS_PER_USER = 5  # abuse limit: every account costs a Team 5 call and a database row


# ---------- Input models (NIST SI-10): unknown fields are rejected ----------
class NewAccount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    currency: Literal["USD", "KHR"]


class Transfer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_account_id: uuid.UUID
    to_account_no: str = Field(pattern=ACCOUNT_NO)
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    memo: str = Field(default="", pattern=MEMO)


class TxQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: uuid.UUID
    memo: str = Field(default="", pattern=MEMO)


class LookupQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_no: str = Field(pattern=ACCOUNT_NO)


class LedgerAdjust(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: uuid.UUID
    new_balance: Decimal = Field(ge=0, max_digits=14, decimal_places=2)
    reason: str = Field(min_length=5, max_length=200, pattern=MEMO.replace("{0,100}", "{5,200}"))


# ---------- Helpers ----------
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def money(value: Decimal) -> str:
    return f"{value.quantize(Decimal('0.01')):.2f}"


def read_balance(row) -> Decimal:
    return Decimal(crypto.decrypt("accounts", "balance", row["id"], row["balance_enc"]))


def write_balance(conn, account_id, value: Decimal):
    enc = crypto.encrypt("accounts", "balance", account_id, money(value))
    conn.execute("UPDATE accounts SET balance_enc = ? WHERE id = ?", (enc, account_id))


def add_tx(conn, account_id, kind, amount, counterparty="", memo=""):
    conn.execute(
        "INSERT INTO transactions (id, account_id, kind, amount, counterparty, memo, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), account_id, kind, money(amount), counterparty, memo, now()),
    )


def owned_account(account_id):
    """Fetch an account and make sure it belongs to the caller (BOLA / IDOR check)."""
    row = db.get_db().execute("SELECT * FROM accounts WHERE id = ?", (str(account_id),)).fetchone()
    if row is None:
        raise ApiError(404, "ACCOUNT_NOT_FOUND", "Account not found.")
    if row["owner"] != g.claims["sub"]:
        log_event(
            "bola_blocked",
            result="403",
            level="warning",
            resource="account",
            resource_id=str(account_id),
        )
        raise ApiError(403, "FORBIDDEN", "You are not allowed to do this.")
    return row


def present_account(row):
    return {
        "id": row["id"],
        "account_no": row["account_no"],
        "currency": row["currency"],
        "balance": money(read_balance(row)),
        "created_at": row["created_at"],
    }


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["T4_DB_PATH"] = str(db_path or config.path("BANKING_DB", "data/banking.db"))
    harden(app, "banking-api")
    db.init_app(app)

    # ----- Normal endpoints: token_use == "access" -----
    @app.get("/api/v1/accounts")
    @require_auth("access")
    def list_accounts():
        rows = (
            db.get_db()
            .execute(
                "SELECT * FROM accounts WHERE owner = ? ORDER BY created_at", (g.claims["sub"],)
            )
            .fetchall()
        )
        return jsonify({"accounts": [present_account(r) for r in rows]})

    @app.post("/api/v1/accounts")
    @require_auth("access")
    def create_account():
        body = parse_json(NewAccount)
        conn = db.get_db()
        count = conn.execute(
            "SELECT COUNT(*) FROM accounts WHERE owner = ?", (g.claims["sub"],)
        ).fetchone()[0]
        if count >= MAX_ACCOUNTS_PER_USER:
            log_event(
                "account_limit_reached", result="409", level="warning", limit=MAX_ACCOUNTS_PER_USER
            )
            raise ApiError(
                409,
                "ACCOUNT_LIMIT_REACHED",
                f"You can have at most {MAX_ACCOUNTS_PER_USER} accounts.",
            )
        account_id = str(uuid.uuid4())  # UUID first: T5 needs the record_id before the INSERT
        enc = crypto.encrypt("accounts", "balance", account_id, "0.00")
        for _ in range(5):  # retry on the (very unlikely) account number collision
            account_no = "10" + "".join(secrets.choice("0123456789") for _ in range(10))
            try:
                conn.execute(
                    "INSERT INTO accounts"
                    " (id, owner, account_no, currency, balance_enc, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (account_id, g.claims["sub"], account_no, body.currency, enc, now()),
                )
                break
            except sqlite3.IntegrityError:
                continue
        else:
            raise ApiError(500, "INTERNAL_ERROR", "Could not create the account.")
        log_event("account_created", account_id=account_id)
        return (
            jsonify(
                {
                    "id": account_id,
                    "account_no": account_no,
                    "currency": body.currency,
                    "balance": "0.00",
                }
            ),
            201,
        )

    @app.get("/api/v1/accounts/lookup")
    @require_auth("access")
    def lookup_account():
        q = parse_query(LookupQuery)
        row = (
            db.get_db()
            .execute(
                "SELECT account_no, currency FROM accounts WHERE account_no = ?", (q.account_no,)
            )
            .fetchone()
        )
        if row is None:
            raise ApiError(404, "ACCOUNT_NOT_FOUND", "Account not found.")
        return jsonify(
            {"account_no": row["account_no"], "currency": row["currency"]}
        )  # no owner, no balance

    @app.get("/api/v1/accounts/<uuid:account_id>")
    @require_auth("access")
    def get_account(account_id):
        return jsonify(present_account(owned_account(account_id)))

    @app.get("/api/v1/transactions")
    @require_auth("access")
    def list_transactions():
        q = parse_query(TxQuery)
        owned_account(q.account_id)
        if looks_like_sqli(
            q.memo
        ):  # not rejected: it travels as data. Log it so T7/T8 can see the attempt.
            log_event(
                "sqli_neutralized",
                result="200",
                level="warning",
                field="memo",
                handling="parameterized_query",
            )
        # Free-text search: the text only ever travels as a bound parameter,
        # never inside the SQL string.
        like = q.memo.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = (
            db.get_db()
            .execute(
                "SELECT id, kind, amount, counterparty, memo, created_at FROM transactions "
                "WHERE account_id = ? AND memo LIKE ? ESCAPE '\\'"
                " ORDER BY created_at DESC LIMIT 100",
                (str(q.account_id), f"%{like}%"),
            )
            .fetchall()
        )
        return jsonify({"transactions": [dict(r) for r in rows]})

    @app.post("/api/v1/transfers")
    @require_auth("access")
    def transfer():
        body = parse_json(Transfer)
        conn = db.get_db()
        src = owned_account(body.from_account_id)
        dst = conn.execute(
            "SELECT * FROM accounts WHERE account_no = ?", (body.to_account_no,)
        ).fetchone()
        if dst is None:
            raise ApiError(404, "ACCOUNT_NOT_FOUND", "Destination account not found.")
        if dst["id"] == src["id"]:
            raise ApiError(400, "INVALID_TRANSFER", "Source and destination must be different.")
        if dst["currency"] != src["currency"]:
            raise ApiError(400, "CURRENCY_MISMATCH", "Accounts use different currencies.")

        conn.execute("BEGIN IMMEDIATE")  # lock the DB so two transfers cannot overspend
        try:
            src_now = conn.execute("SELECT * FROM accounts WHERE id = ?", (src["id"],)).fetchone()
            dst_now = conn.execute("SELECT * FROM accounts WHERE id = ?", (dst["id"],)).fetchone()
            src_balance = read_balance(src_now)
            if src_balance < body.amount:
                raise ApiError(409, "INSUFFICIENT_FUNDS", "Not enough balance.")
            write_balance(conn, src["id"], src_balance - body.amount)
            write_balance(conn, dst["id"], read_balance(dst_now) + body.amount)
            add_tx(conn, src["id"], "debit", body.amount, dst["account_no"], body.memo)
            add_tx(conn, dst["id"], "credit", body.amount, src["account_no"], body.memo)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        log_event("transfer_completed", from_account=src["id"], to_account=dst["id"])
        return jsonify({"status": "completed", "from_balance": money(src_balance - body.amount)})

    # ----- Privileged endpoint: token_use == "jit" + elevated_role db_operator -----
    @app.post("/api/v1/admin/ledger-adjust")
    @require_auth("jit", elevated_roles=("db_operator",))
    def ledger_adjust():
        body = parse_json(LedgerAdjust)
        conn = db.get_db()
        row = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (str(body.account_id),)
        ).fetchone()
        if row is None:
            raise ApiError(404, "ACCOUNT_NOT_FOUND", "Account not found.")
        old = read_balance(row)
        conn.execute("BEGIN IMMEDIATE")
        try:
            write_balance(conn, row["id"], body.new_balance)
            add_tx(conn, row["id"], "adjustment", abs(body.new_balance - old), "", body.reason)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        c = g.claims  # audit trail: who, under which change ticket, approved by whom
        log_event(
            "ledger_adjusted",
            account_id=row["id"],
            jti=c.get("jti"),
            ticket=c.get("ticket"),
            approved_by=c.get("approved_by"),
            elevated_role=c.get("elevated_role"),
        )
        return jsonify({"status": "adjusted", "balance": money(body.new_balance)})

    return app


if __name__ == "__main__":
    create_app().run(
        host=config.get("BIND_HOST", "127.0.0.1"),
        port=int(config.get("BANKING_PORT", "5001")),
        request_handler=ApiRequestHandler,
    )
