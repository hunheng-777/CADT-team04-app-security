"""Validation of Team 1 JWTs.

Order of checks (reject at the first failure):
 1. signature (RS256 only, key from T1's JWKS)      -> 401
 2. exp / iss / aud                                  -> 401
 3. live revocation check at T1 (/api/v1/pam/verify) -> 401 (503 if T1 is unreachable: fail closed)
 4. token_use / roles / JIT claims                   -> 403
"""

import functools
import ssl
from pathlib import Path

import jwt
import requests
from flask import g, request
from jwt import PyJWKClient

from . import config
from .logs import log_event
from .responses import ApiError

_jwks_client = None


def _ca_file():
    return str(config.path("T1_CA_CERT", "certs/t1_ca_cert.pem"))


def _signing_key(token):
    if config.is_live():
        global _jwks_client
        if _jwks_client is None:
            ctx = ssl.create_default_context(cafile=_ca_file())
            url = config.require("T1_BASE_URL").rstrip("/") + "/.well-known/jwks.json"
            _jwks_client = PyJWKClient(url, ssl_context=ctx)  # caches keys
        return _jwks_client.get_signing_key_from_jwt(token).key
    # mock mode (tests / offline): a local public key instead of T1's JWKS
    return Path(config.require("T1_TEST_PUBLIC_KEY")).read_text()


def decode_token(token):
    """Verify signature + exp/iss/aud. Returns the claims or raises ApiError(401)."""
    try:
        key = _signing_key(token)
        return jwt.decode(
            token,
            key,
            algorithms=["RS256"],  # fixed: never let the token choose its algorithm
            audience=config.get("EXPECTED_AUD", "t4-banking-api"),
            issuer=config.get("EXPECTED_ISS", "https://auth.cadt.edu.kh"),
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        log_event("token_rejected", result="401", level="warning", reason=type(exc).__name__)
        raise ApiError(401, "INVALID_TOKEN", "Token is invalid or expired.") from exc


def check_revocation(token):
    """Ask T1 if Team 8 revoked this token. Skipped in mock mode."""
    if not config.is_live():
        return
    url = config.require("T1_BASE_URL").rstrip("/") + "/api/v1/pam/verify"
    try:
        r = requests.post(
            url,
            json={"token": token, "audience": config.get("EXPECTED_AUD", "t4-banking-api")},
            verify=_ca_file(),
            timeout=5,
        )
    except requests.RequestException as exc:
        raise ApiError(
            503, "AUTH_SERVICE_UNAVAILABLE", "Cannot verify the token right now."
        ) from exc
    if r.status_code != 200:
        raise ApiError(401, "TOKEN_REVOKED", "Token is invalid or revoked.")


def require_auth(kind="access", roles=None, elevated_roles=None):
    """Decorator for endpoints.

    kind="access": normal user token (token_use == "access"); roles = allowed roles (optional).
    kind="jit":    privileged token (token_use == "jit") with elevated_role, ticket, approved_by.
    """

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer ") or len(header) < 20:
                log_event("auth_failed", result="401", level="warning", reason="missing_token")
                raise ApiError(401, "MISSING_TOKEN", "Send 'Authorization: Bearer <token>'.")
            token = header[7:].strip()
            try:
                claims = decode_token(token)
                check_revocation(token)
            except ApiError as exc:
                if (
                    exc.code != "INVALID_TOKEN"
                ):  # INVALID_TOKEN was already logged as token_rejected
                    log_event(
                        "auth_failed", result=str(exc.status), level="warning", reason=exc.code
                    )
                raise
            g.claims = claims

            def deny(reason):
                log_event(
                    "access_denied",
                    result="403",
                    level="warning",
                    reason=reason,
                    jti=claims.get("jti"),
                    token_use=claims.get("token_use"),
                )
                raise ApiError(403, "FORBIDDEN", "You are not allowed to do this.")

            if claims.get("token_use") != kind:
                deny("wrong_token_use")
            if roles and not set(roles) & set(claims.get("roles", [])):
                deny("missing_role")
            if kind == "jit":
                if claims.get("elevated_role") not in (elevated_roles or ()):
                    deny("elevated_role_not_allowed")
                if not claims.get("ticket") or not claims.get("approved_by"):
                    deny("missing_ticket_or_approver")
            return fn(*args, **kwargs)

        return wrapper

    return decorator
