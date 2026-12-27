"""Citizen API (port 5002). Owner: Member 2."""

import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone

from flask import Flask, g, jsonify
from pydantic import BaseModel, ConfigDict, Field

from common import config
from common import crypto_client as crypto
from common.auth import require_auth
from common.logs import log_event
from common.responses import ApiError
from common.security import ApiRequestHandler, harden
from common.validation import parse_json, parse_query

from . import db

APP_ID = re.compile(r"^APP-[0-9A-Za-z]{4,12}$")


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(pattern=r"^[A-Za-z][A-Za-z .'-]{1,99}$")
    email: str = Field(pattern=r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
    national_id: str = Field(pattern=r"^[0-9]{9,12}$")


class NewApplication(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(pattern=r"^[A-Za-z0-9 .,'()/-]{3,100}$")


class LookupQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    national_id: str = Field(pattern=r"^[0-9]{9,12}$")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask(value: str) -> str:
    return "*" * (len(value) - 4) + value[-4:]


def owned_application(application_id):
    if not APP_ID.match(application_id):
        raise ApiError(400, "INVALID_INPUT", "Invalid application id.")
    row = (
        db.get_db().execute("SELECT * FROM applications WHERE id = ?", (application_id,)).fetchone()
    )
    if row is None:
        raise ApiError(404, "APPLICATION_NOT_FOUND", "Application not found.")
    if row["owner"] != g.claims["sub"]:
        log_event(
            "bola_blocked",
            result="403",
            level="warning",
            resource="application",
            resource_id=application_id,
        )
        raise ApiError(403, "FORBIDDEN", "You are not allowed to do this.")
    return row


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["T4_DB_PATH"] = str(db_path or config.path("CITIZEN_DB", "data/citizen.db"))
    harden(app, "citizen-api")
    db.init_app(app)

    @app.get("/api/v1/citizens/me")
    @require_auth("access")
    def get_profile():
        row = (
            db.get_db()
            .execute("SELECT * FROM citizens WHERE username = ?", (g.claims["sub"],))
            .fetchone()
        )
        if row is None:
            raise ApiError(404, "PROFILE_NOT_FOUND", "No profile yet. Create one with PUT.")
        national_id = crypto.decrypt("citizens", "national_id", row["id"], row["national_id_enc"])
        return jsonify(
            {
                "username": row["username"],
                "full_name": row["full_name"],
                "email": row["email"],
                "national_id": mask(national_id),
            }
        )  # masked: the full number never leaves the API

    @app.put("/api/v1/citizens/me")
    @require_auth("access")
    def save_profile():
        body = parse_json(Profile)
        conn = db.get_db()
        row = conn.execute(
            "SELECT id FROM citizens WHERE username = ?", (g.claims["sub"],)
        ).fetchone()
        citizen_id = row["id"] if row else str(uuid.uuid4())  # UUID is created before encrypting
        enc = crypto.encrypt("citizens", "national_id", citizen_id, body.national_id)
        bidx = crypto.blind_index("national_id", body.national_id)
        try:
            if row:
                conn.execute(
                    "UPDATE citizens SET full_name = ?, email = ?,"
                    " national_id_enc = ?, national_id_bidx = ? WHERE id = ?",
                    (body.full_name, body.email, enc, bidx, citizen_id),
                )
            else:
                conn.execute(
                    "INSERT INTO citizens"
                    " (id, username, full_name, email"
                    ", national_id_enc, national_id_bidx, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (citizen_id, g.claims["sub"], body.full_name, body.email, enc, bidx, now()),
                )
        except sqlite3.IntegrityError:
            raise ApiError(
                409, "NATIONAL_ID_ALREADY_REGISTERED", "This National ID is already registered."
            )
        log_event("profile_saved", created=row is None)
        return jsonify({"status": "saved"}), (200 if row else 201)

    @app.get("/api/v1/citizens/lookup")
    @require_auth("access", roles=("staff",))
    def lookup_citizen():
        q = parse_query(LookupQuery)
        bidx = crypto.blind_index(
            "national_id", q.national_id
        )  # search the index, not the ciphertext
        row = (
            db.get_db()
            .execute("SELECT username, full_name FROM citizens WHERE national_id_bidx = ?", (bidx,))
            .fetchone()
        )
        log_event("citizen_lookup", found=row is not None)
        if row is None:
            raise ApiError(404, "CITIZEN_NOT_FOUND", "No citizen found.")
        return jsonify({"username": row["username"], "full_name": row["full_name"]})

    @app.get("/api/v1/applications")
    @require_auth("access")
    def list_applications():
        rows = (
            db.get_db()
            .execute(
                "SELECT id, title, status, created_at FROM applications"
                " WHERE owner = ? ORDER BY created_at",
                (g.claims["sub"],),
            )
            .fetchall()
        )
        return jsonify({"applications": [dict(r) for r in rows]})

    @app.post("/api/v1/applications")
    @require_auth("access")
    def create_application():
        body = parse_json(NewApplication)
        application_id = "APP-" + secrets.token_hex(4).upper()
        db.get_db().execute(
            "INSERT INTO applications (id, owner, title, status, created_at)"
            " VALUES (?, ?, ?, 'SUBMITTED', ?)",
            (application_id, g.claims["sub"], body.title, now()),
        )
        log_event("application_created", application_id=application_id)
        return jsonify({"id": application_id, "title": body.title, "status": "SUBMITTED"}), 201

    @app.get("/api/v1/applications/<application_id>")
    @require_auth("access")
    def get_application(application_id):
        row = owned_application(application_id)
        return jsonify({k: row[k] for k in ("id", "title", "status", "created_at")})

    @app.delete("/api/v1/applications/<application_id>")
    @require_auth("access")
    def delete_application(application_id):
        row = owned_application(application_id)
        db.get_db().execute("DELETE FROM applications WHERE id = ?", (row["id"],))
        log_event("application_deleted", application_id=row["id"])
        return "", 204

    return app


if __name__ == "__main__":
    create_app().run(
        host=config.get("BIND_HOST", "127.0.0.1"),
        port=int(config.get("CITIZEN_PORT", "5002")),
        request_handler=ApiRequestHandler,
    )
