"""Citizen portal (Member 1). Serves the UI and forwards calls to our APIs and to Team 10.

The browser only talks to this server. The T1 token is kept here (server-side session),
so the browser never holds it in JavaScript, and T5/T10 addresses are not exposed.
"""

import secrets
import time
import uuid

import requests
from flask import Flask, Response, g, jsonify, make_response, request, send_from_directory
from pydantic import BaseModel, ConfigDict, Field

from common import config
from common.auth import check_revocation, decode_token
from common.logs import log_event
from common.responses import ApiError
from common.security import ApiRequestHandler, harden
from common.validation import parse_json

STATIC = config.ROOT / "portal" / "static"
SESSIONS = {}  # session id -> {"token": ..., "exp": ..., "sub": ..., "roles": [...]}


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=8000)


class Chat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=1000)


def current_session():
    sid = request.cookies.get("sid")
    session = SESSIONS.get(sid)
    if session and session["exp"] < time.time():
        SESSIONS.pop(sid, None)
        session = None
    return session


def forward(method, base_url, path, token=None, json=None, params=None, request_id=None):
    headers = {"X-Request-ID": request_id or g.request_id}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        r = requests.request(
            method,
            base_url.rstrip("/") + path,
            headers=headers,
            json=json,
            params=params,
            timeout=10,
        )
    except requests.RequestException:
        raise ApiError(
            503, "SERVICE_UNAVAILABLE", "The service is unavailable. Please try again later."
        )
    return Response(r.content, status=r.status_code, content_type="application/json")


def create_app():
    app = Flask(__name__, static_folder=str(STATIC), static_url_path="/static")
    harden(app, "portal", ui=True)

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    # ---- login / logout ----
    # TODO(M1): replace the "paste token" login with the real T1 login flow once T1 shares it.
    @app.post("/session")
    def login():
        body = parse_json(Login)
        token = body.token.strip()  # people paste tokens with stray spaces/newlines
        claims = decode_token(token)  # signature, exp, iss, aud
        check_revocation(token)
        if claims.get("token_use") != "access":
            raise ApiError(403, "FORBIDDEN", "Use a normal access token to sign in.")
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = {
            "token": token,
            "exp": claims["exp"],
            "sub": claims["sub"],
            "roles": claims.get("roles", []),
        }
        log_event("portal_login", user=claims["sub"])
        resp = make_response(jsonify({"sub": claims["sub"], "roles": claims.get("roles", [])}))
        resp.set_cookie(
            "sid",
            sid,
            httponly=True,
            samesite="Strict",
            secure=request.is_secure,
            max_age=max(60, int(claims["exp"] - time.time())),
        )
        return resp

    @app.delete("/session")
    def logout():
        SESSIONS.pop(request.cookies.get("sid"), None)
        resp = make_response("", 204)
        resp.delete_cookie("sid")
        return resp

    @app.get("/bff/whoami")
    def whoami():
        s = current_session()
        if not s:
            raise ApiError(401, "NOT_SIGNED_IN", "Please sign in.")
        return jsonify({"sub": s["sub"], "roles": s["roles"], "exp": s["exp"]})

    # ---- forwarding to our own APIs (need a session) ----
    def need_token():
        s = current_session()
        if not s:
            raise ApiError(401, "NOT_SIGNED_IN", "Please sign in.")
        return s["token"]

    @app.get("/bff/profile")
    def profile():
        return forward(
            "GET",
            config.get("CITIZEN_URL", "http://127.0.0.1:5002"),
            "/api/v1/citizens/me",
            need_token(),
        )

    @app.get("/bff/accounts")
    def accounts():
        return forward(
            "GET",
            config.get("BANKING_URL", "http://127.0.0.1:5001"),
            "/api/v1/accounts",
            need_token(),
        )

    @app.get("/bff/applications")
    def applications():
        return forward(
            "GET",
            config.get("CITIZEN_URL", "http://127.0.0.1:5002"),
            "/api/v1/applications",
            need_token(),
        )

    # ---- chat: portal server -> Team 10 guardrail proxy ----
    @app.post("/bff/chat")
    def chat():
        body = parse_json(Chat)
        s = current_session()  # chat also works for visitors who are not signed in
        rid = "t4-t10-" + uuid.uuid4().hex[:12]
        log_event("chat_forwarded", t10_request_id=rid)
        return forward(
            "POST",
            config.get("T10_BASE_URL", "http://127.0.0.1:8010"),
            "/v1/chat",
            token=s["token"] if s else None,
            json={"message": body.message},
            request_id=rid,
        )

    return app


if __name__ == "__main__":
    import ssl
    from pathlib import Path

    app = create_app()
    cert, key = config.ROOT / "certs" / "portal.crt", config.ROOT / "certs" / "portal.key"
    host, port = config.get("BIND_HOST", "127.0.0.1"), int(config.get("PORTAL_PORT", "8080"))
    if (
        Path(cert).exists() and Path(key).exists()
    ):  # TLS 1.3 only (run scripts/make_portal_cert.py first)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert, key)
        app.run(host=host, port=port, ssl_context=ctx, request_handler=ApiRequestHandler)
    else:
        app.run(host=host, port=port, request_handler=ApiRequestHandler)
