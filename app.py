"""app.py - Flask endpoints. debug=False, no secrets in code."""
import os
import re
import uuid
from uuid import UUID

import requests
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from pydantic import ValidationError

import audit_logger
import crypto_client as cc
from auth import require_internal_service, require_jit_jwt
from db import get_connection, init_db
from schemas import AiAssistRequest, TransactionQuery, TransferRequest

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200_000  # reject huge bodies (413)

TEAM10_PROXY_URL = os.environ.get("TEAM10_PROXY_URL", "http://127.0.0.1:8010")
REQ_ID_RE = re.compile(r"^[a-zA-Z0-9-]{8,64}$")


# ---------------------------------------------------------------- hooks
@app.before_request
def assign_request_id():
    incoming = request.headers.get("X-Request-ID", "")
    g.request_id = incoming if REQ_ID_RE.match(incoming) else str(uuid.uuid4())
    g.actor_sub = None


@app.after_request
def add_headers_and_log(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["X-Request-ID"] = g.get("request_id", "")
    if request.path != "/healthz":
        audit_logger.log_event(
            "request", request_id=g.get("request_id"),
            actor_sub=g.get("actor_sub"), client_ip=request.remote_addr,
            status_code=resp.status_code,
            details={"method": request.method, "path": request.path},
        )
    return resp


def bad_request(reason="validation"):
    audit_logger.log_event(
        "validation_blocked", severity="WARNING",
        request_id=g.get("request_id"), actor_sub=g.get("actor_sub"),
        client_ip=request.remote_addr, status_code=400,
        details={"reason": reason, "path": request.path},
    )
    return jsonify({"error": "INVALID_REQUEST"}), 400


@app.errorhandler(404)
def not_found(_e):
    return jsonify({"error": "NOT_FOUND"}), 404


@app.errorhandler(405)
def not_allowed(_e):
    return jsonify({"error": "METHOD_NOT_ALLOWED"}), 405


@app.errorhandler(413)
def too_large(_e):
    return jsonify({"error": "PAYLOAD_TOO_LARGE"}), 413


@app.errorhandler(Exception)
def unhandled(e):
    # Never leak stack traces. Log only the exception TYPE.
    audit_logger.log_event(
        "server_error", severity="ERROR", request_id=g.get("request_id"),
        client_ip=request.remote_addr, status_code=500,
        details={"type": type(e).__name__},
    )
    return jsonify({"error": "INTERNAL_ERROR"}), 500


def parse_uuid(value):
    try:
        u = UUID(value)
        return u if u.version == 4 else None
    except (ValueError, AttributeError, TypeError):
        return None


# ---------------------------------------------------------------- 1. health
@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200


# ---------------------------------------------------------------- 2. accounts
@app.get("/api/v1/accounts/<user_id>")
@require_jit_jwt
def get_accounts(user_id):
    uid = parse_uuid(user_id)
    if uid is None:
        return bad_request("bad_uuid")
    uid = str(uid)
    # Authorization: a citizen may only read their own accounts (anti-IDOR)
    if g.claims.get("sub") != uid:
        audit_logger.log_event(
            "forbidden_access", severity="WARNING", request_id=g.request_id,
            actor_sub=g.actor_sub, client_ip=request.remote_addr,
            status_code=403, details={"path": request.path},
        )
        return jsonify({"error": "FORBIDDEN"}), 403

    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT id, balance, currency FROM accounts WHERE user_id = ?", (uid,)
        ).fetchall()
        out = []
        for r in rows:
            cents = int(cc.decrypt("accounts", "balance", r["id"], r["balance"]))
            out.append({"account_id": r["id"], "balance_cents": cents,
                        "currency": r["currency"]})
        return jsonify({"user_id": uid, "accounts": out}), 200
    except cc.TamperError:
        audit_logger.log_event(
            "ciphertext_tamper_detected", severity="CRITICAL",
            request_id=g.request_id, actor_sub=g.actor_sub,
            client_ip=request.remote_addr, status_code=500,
        )
        return jsonify({"error": "INTERNAL_ERROR"}), 500
    except cc.CryptoError:
        return jsonify({"error": "SERVICE_UNAVAILABLE"}), 503
    finally:
        conn.close()


# ---------------------------------------------------------------- 3. transfers
class TransferFailure(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def do_transfer(conn, data, owner_sub=None):
    """Atomic transfer. owner_sub=None means trusted internal caller (Team 10)."""
    frm, to = str(data.from_account_id), str(data.to_account_id)
    conn.execute("BEGIN IMMEDIATE")   # take the write lock BEFORE reading balances
    try:
        a = conn.execute(
            "SELECT id, user_id, balance FROM accounts WHERE id = ?", (frm,)
        ).fetchone()
        b = conn.execute(
            "SELECT id, balance FROM accounts WHERE id = ?", (to,)
        ).fetchone()
        if a is None or b is None:
            raise TransferFailure(404, "ACCOUNT_NOT_FOUND")
        if owner_sub is not None and a["user_id"] != owner_sub:
            raise TransferFailure(403, "FORBIDDEN")

        bal_a = int(cc.decrypt("accounts", "balance", frm, a["balance"]))
        bal_b = int(cc.decrypt("accounts", "balance", to, b["balance"]))
        if bal_a < data.amount_cents:
            raise TransferFailure(422, "INSUFFICIENT_FUNDS")

        new_a = cc.encrypt("accounts", "balance", frm, str(bal_a - data.amount_cents))
        new_b = cc.encrypt("accounts", "balance", to, str(bal_b + data.amount_cents))
        tx_id = str(uuid.uuid4())

        conn.execute("UPDATE accounts SET balance = ? WHERE id = ?", (new_a, frm))
        conn.execute("UPDATE accounts SET balance = ? WHERE id = ?", (new_b, to))
        conn.execute(
            "INSERT INTO transactions (id, from_account_id, to_account_id, "
            "amount_cents, reference) VALUES (?, ?, ?, ?, ?)",
            (tx_id, frm, to, data.amount_cents, data.reference),
        )
        conn.execute("COMMIT")
        return tx_id
    except Exception:
        conn.execute("ROLLBACK")      # no half-transfers, ever
        raise


def run_transfer(owner_sub):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return bad_request("malformed_json")
    try:
        data = TransferRequest.model_validate(body)
    except ValidationError:
        return bad_request("schema")
    if data.from_account_id.version != 4 or data.from_account_id == data.to_account_id:
        return bad_request("same_account")

    conn = get_connection()
    try:
        tx_id = do_transfer(conn, data, owner_sub)
    except TransferFailure as f:
        audit_logger.log_event(
            "transfer_rejected", severity="WARNING", request_id=g.request_id,
            actor_sub=g.actor_sub, client_ip=request.remote_addr,
            status_code=f.status, details={"code": f.code},
        )
        return jsonify({"error": f.code}), f.status
    except cc.TamperError:
        audit_logger.log_event(
            "ciphertext_tamper_detected", severity="CRITICAL",
            request_id=g.request_id, actor_sub=g.actor_sub,
            client_ip=request.remote_addr, status_code=500,
        )
        return jsonify({"error": "INTERNAL_ERROR"}), 500
    except cc.CryptoError:
        return jsonify({"error": "SERVICE_UNAVAILABLE"}), 503
    finally:
        conn.close()

    audit_logger.log_event(
        "transfer_completed", request_id=g.request_id, actor_sub=g.actor_sub,
        client_ip=request.remote_addr, status_code=201,
        details={"transaction_id": tx_id, "amount_cents": data.amount_cents},
    )
    return jsonify({"transaction_id": tx_id, "status": "completed"}), 201


@app.post("/api/v1/transfers")
@require_jit_jwt
def create_transfer():
    return run_transfer(owner_sub=g.claims.get("sub"))


@app.post("/api/v1/internal/transfers")
@require_internal_service
def internal_transfer():
    """Team 10 callback (contract section 8). Amounts in integer cents."""
    return run_transfer(owner_sub=None)


# ---------------------------------------------------------------- 4. transactions
def escape_like(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.get("/api/v1/transactions")
@require_jit_jwt
def list_transactions():
    raw = request.args.get("q", request.args.get("reference", ""))
    try:
        query = TransactionQuery.model_validate({"q": raw})
    except ValidationError:
        return bad_request("schema")

    pattern = "%" + escape_like(query.q) + "%"
    conn = get_connection()
    try:
        # Only transactions touching the caller's own accounts
        rows = conn.execute(
            "SELECT t.id, t.from_account_id, t.to_account_id, t.amount_cents, "
            "t.reference, t.created_at FROM transactions t "
            "WHERE t.reference LIKE ? ESCAPE '\\' "
            "AND (t.from_account_id IN (SELECT id FROM accounts WHERE user_id = ?) "
            "  OR t.to_account_id IN (SELECT id FROM accounts WHERE user_id = ?)) "
            "ORDER BY t.created_at DESC LIMIT 100",
            (pattern, g.claims.get("sub"), g.claims.get("sub")),
        ).fetchall()
        return jsonify([dict(r) for r in rows]), 200
    finally:
        conn.close()


# ---------------------------------------------------------------- 5. ai-assist
T10_PASSTHROUGH = {401, 403, 413, 422, 429, 500, 503}
SAFE_T10_ERRORS = {
    401: "AUTH_REQUIRED", 403: "REJECTED", 413: "PAYLOAD_TOO_LARGE",
    422: "INVALID_REQUEST", 429: "RATE_LIMITED", 500: "AI_SERVICE_ERROR",
    503: "AI_SERVICE_UNAVAILABLE",
}


@app.post("/api/v1/ai-assist")
@require_jit_jwt
def ai_assist():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return bad_request("malformed_json")
    try:
        data = AiAssistRequest.model_validate(body)
    except ValidationError:
        return bad_request("schema")

    try:
        resp = requests.post(
            f"{TEAM10_PROXY_URL}/v1/chat",
            json=data.model_dump(exclude_none=True),
            headers={
                "Authorization": request.headers.get("Authorization", ""),
                "X-Request-ID": g.request_id,
            },
            timeout=30,
        )
    except requests.RequestException:
        return jsonify({"error": "AI_SERVICE_UNAVAILABLE"}), 503

    try:
        payload = resp.json()
    except ValueError:
        return jsonify({"error": "AI_SERVICE_ERROR"}), 502

    if resp.status_code == 200:
        keys = ("status", "answer", "notice", "sources", "redactions", "actions")
        return jsonify({k: payload.get(k) for k in keys if k in payload}), 200
    if resp.status_code == 202:
        keys = ("status", "answer", "approval")
        return jsonify({k: payload.get(k) for k in keys if k in payload}), 202
    if resp.status_code in T10_PASSTHROUGH:
        audit_logger.log_event(
            "ai_proxy_rejected", severity="WARNING", request_id=g.request_id,
            actor_sub=g.actor_sub, client_ip=request.remote_addr,
            status_code=resp.status_code,
        )
        body_out = {"error": SAFE_T10_ERRORS[resp.status_code]}
        # T10 error codes are a fixed enum (e.g. TOKEN_EXPIRED), safe to forward
        code = payload.get("error") or payload.get("code")
        if isinstance(code, str) and re.match(r"^[A-Z_]{3,64}$", code):
            body_out["error"] = code
        return jsonify(body_out), resp.status_code
    return jsonify({"error": "AI_SERVICE_ERROR"}), 502


if __name__ == "__main__":
    init_db()
    # debug=False is mandatory (SAST/DAST). Bind to localhost; use a real WSGI server in prod.
    app.run(host="127.0.0.1", port=5000, debug=False)