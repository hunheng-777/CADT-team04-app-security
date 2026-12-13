"""auth.py - JWT middleware. AUTH_MODE=rs256 (Team 1 JWKS) or hs256 (tests/offline)."""
import hmac
import os
import time
from functools import wraps

import jwt
import requests
from dotenv import load_dotenv
from flask import g, jsonify, request

import audit_logger

load_dotenv()

AUTH_MODE = os.environ.get("AUTH_MODE", "rs256").lower()
JWT_SECRET = os.environ.get("JWT_SECRET", "")                 # hs256 only
INTERNAL_SERVICE_TOKEN = os.environ.get("INTERNAL_SERVICE_TOKEN", "")

T1_JWKS_URL = os.environ.get("T1_JWKS_URL", "")
T1_VERIFY_URL = os.environ.get("T1_VERIFY_URL", "")
T1_CA_CERT = os.environ.get("T1_CA_CERT", "certs/t1_ca_cert.pem")
T1_ISSUER = os.environ.get("T1_ISSUER", "https://auth.cadt.edu.kh")
T1_AUDIENCE = os.environ.get("T1_AUDIENCE", "t4-banking-api")
CHECK_REVOCATION = os.environ.get("T1_CHECK_REVOCATION", "true").lower() == "true"
TIMEOUT = 5
JWKS_TTL = 600

_jwks_cache = {"keys": {}, "fetched": 0.0}


class AuthError(Exception):
    def __init__(self, code, status=401):
        self.code, self.status = code, status


def _deny(code, status=401):
    audit_logger.log_event(
        "auth_failed", severity="WARNING",
        request_id=getattr(g, "request_id", None),
        client_ip=request.remote_addr, status_code=status,
        details={"code": code, "path": request.path},
    )
    return jsonify({"error": code}), status


def _refresh_jwks():
    try:
        resp = requests.get(T1_JWKS_URL, verify=T1_CA_CERT, timeout=TIMEOUT)
        resp.raise_for_status()
        keys = {}
        for jwk in resp.json().get("keys", []):
            if jwk.get("kty") == "RSA" and jwk.get("kid"):
                keys[jwk["kid"]] = jwt.PyJWK(jwk).key
    except (requests.RequestException, ValueError, jwt.PyJWTError):
        raise AuthError("AUTH_UNAVAILABLE", 503)
    _jwks_cache["keys"] = keys
    _jwks_cache["fetched"] = time.time()


def _get_key(kid):
    stale = time.time() - _jwks_cache["fetched"] > JWKS_TTL
    if stale or kid not in _jwks_cache["keys"]:
        _refresh_jwks()
    key = _jwks_cache["keys"].get(kid)
    if key is None:
        raise AuthError("INVALID_TOKEN")
    return key


def _check_revocation(token):
    """Ask Team 1 if the token was revoked (SOAR). Fail closed if unreachable."""
    try:
        resp = requests.post(
            T1_VERIFY_URL, json={"token": token, "audience": T1_AUDIENCE},
            verify=T1_CA_CERT, timeout=TIMEOUT,
        )
    except requests.RequestException:
        raise AuthError("AUTH_UNAVAILABLE", 503)
    if resp.status_code == 401:
        raise AuthError("TOKEN_REVOKED")
    if resp.status_code != 200:
        raise AuthError("AUTH_UNAVAILABLE", 503)


def _verify(token):
    """Return claims or raise. The only function that knows the mode."""
    if AUTH_MODE == "hs256":
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"],
                          options={"require": ["exp", "sub"]})
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "RS256":          # never let the token pick the algorithm
        raise AuthError("INVALID_TOKEN")
    claims = jwt.decode(
        token, _get_key(header.get("kid")), algorithms=["RS256"],
        audience=T1_AUDIENCE, issuer=T1_ISSUER,
        options={"require": ["exp", "sub", "iss", "aud"]},
    )
    if CHECK_REVOCATION:
        _check_revocation(token)
    return claims


def require_jit_jwt(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer ") or len(header) < 20:
            return _deny("AUTH_REQUIRED")
        token = header[7:].strip()
        try:
            claims = _verify(token)
        except jwt.ExpiredSignatureError:
            return _deny("TOKEN_EXPIRED")
        except AuthError as e:
            return _deny(e.code, e.status)
        except jwt.PyJWTError:
            return _deny("INVALID_TOKEN")
        g.claims = claims
        g.actor_sub = claims.get("sub")
        return fn(*args, **kwargs)
    return wrapper


def require_internal_service(fn):
    """For Team 10 -> Team 4 callbacks (X-Internal-Service-Token header)."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        sent = request.headers.get("X-Internal-Service-Token", "")
        if not INTERNAL_SERVICE_TOKEN or not hmac.compare_digest(sent, INTERNAL_SERVICE_TOKEN):
            return _deny("AUTH_REQUIRED")
        g.actor_sub = "service:t10"
        return fn(*args, **kwargs)
    return wrapper
