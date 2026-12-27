"""Shared Flask hardening: security headers, request logging, safe JSON errors."""

import re
import time
import uuid

from flask import g, jsonify, request
from pydantic import ValidationError
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler

from .crypto_client import CryptoUnavailable
from .logs import log_event
from .responses import ApiError, error_response

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SQLI = re.compile(
    r"(?i)(\bunion\b.{0,40}\bselect\b|\b(or|and)\b\s+\S+\s*=\s*\S+|--|/\*|"
    r";\s*(drop|select|insert|update|delete)\b|'\s*(or|and)\b|\bsleep\s*\()"
)


class ApiRequestHandler(WSGIRequestHandler):
    """Dev-server handler: the Server header says "api" instead of the software name and version.

    Python's web server adds that header itself, so an after_request header would be a second line.
    Gunicorn (Docker) always sends "Server: gunicorn", without a version.
    """

    def version_string(self):
        return "api"


def looks_like_sqli(text):
    """Cheap label for logs/alerts only. The real defence is validation + parameterized queries."""
    return isinstance(text, str) and bool(_SQLI.search(text))


def _request_has_sqli():
    values = list(request.args.values())
    body = request.get_json(silent=True)
    if isinstance(body, dict):
        values += [v for v in body.values() if isinstance(v, str)]
    return any(looks_like_sqli(v) for v in values)


API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def harden(app, service, ui=False):
    app.config["T4_SERVICE"] = service
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # reject huge bodies (413)

    @app.before_request
    def _start():
        rid = request.headers.get("X-Request-ID", "")
        g.request_id = rid if _REQUEST_ID.match(rid) else uuid.uuid4().hex
        g.started = time.time()

    @app.after_request
    def _after(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = UI_CSP if ui else API_CSP
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Request-ID"] = g.get("request_id", "")
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        log_event(
            "http_request",
            result=str(resp.status_code),
            method=request.method,
            path=request.path,
            ms=int((time.time() - g.get("started", time.time())) * 1000),
        )
        return resp

    @app.errorhandler(ValidationError)
    def _invalid(exc):
        details = [
            {"field": ".".join(str(p) for p in e["loc"]), "issue": e["msg"]} for e in exc.errors()
        ]
        extra = {"attack": "sqli"} if _request_has_sqli() else {}
        log_event(
            "input_rejected",
            result="400",
            level="warning",
            fields=[d["field"] for d in details],
            **extra
        )
        return error_response(400, "INVALID_INPUT", "Request failed validation.", details)

    @app.errorhandler(ApiError)
    def _api_error(exc):
        return error_response(exc.status, exc.code, exc.message, exc.details)

    @app.errorhandler(CryptoUnavailable)
    def _crypto(exc):
        log_event("crypto_unavailable", result="503", level="error", reason=str(exc))
        return error_response(
            503,
            "ENCRYPTION_SERVICE_UNAVAILABLE",
            "Encryption service unavailable. Try again later.",
        )

    @app.errorhandler(HTTPException)
    def _http(exc):
        return error_response(
            exc.code or 500, exc.name.upper().replace(" ", "_"), exc.description or exc.name
        )

    @app.errorhandler(Exception)
    def _unexpected(exc):
        log_event("unhandled_error", result="500", level="error", error_type=type(exc).__name__)
        return error_response(500, "INTERNAL_ERROR", "Something went wrong.")

    @app.get("/health")
    def _health():
        return jsonify({"status": "ok", "service": service})
