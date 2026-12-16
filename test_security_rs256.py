"""test_security_rs256.py - proves the Team 1 RS256 path offline.
Uses a throwaway RSA key and fakes Team 1's JWKS + revocation replies."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import auth
import db
import test_security as base      # loads env first, reuses the same app
from jwt.algorithms import RSAAlgorithm

ISS = "https://auth.cadt.edu.kh"
AUD = "t4-banking-api"
KID = "t1-rs256-1"

_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PRIV_PEM = _PRIV.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption())
_JWK = RSAAlgorithm.to_jwk(_PRIV.public_key(), as_dict=True)
_JWK.update({"kid": KID, "alg": "RS256", "use": "sig"})


class Resp:
    def __init__(self, status=200, payload=None):
        self.status_code, self._p = status, payload or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise auth.requests.HTTPError("bad status")

    def json(self):
        return self._p


def tok(**over):
    claims = {"sub": "user-1", "iss": ISS, "aud": AUD,
              "exp": int(time.time()) + 900, "token_use": "jit"}
    claims.update(over)
    return jwt.encode(claims, _PRIV_PEM, algorithm="RS256", headers={"kid": KID})


@pytest.fixture()
def rs(monkeypatch):
    db.init_db()
    monkeypatch.setattr(auth, "AUTH_MODE", "rs256")
    monkeypatch.setattr(auth, "T1_ISSUER", ISS)
    monkeypatch.setattr(auth, "T1_AUDIENCE", AUD)
    monkeypatch.setattr(auth, "CHECK_REVOCATION", True)
    monkeypatch.setattr(auth, "T1_JWKS_URL", "https://t1.invalid/jwks")
    monkeypatch.setattr(auth, "T1_VERIFY_URL", "https://t1.invalid/verify")
    monkeypatch.setattr(auth, "_jwks_cache", {"keys": {}, "fetched": 0.0})
    monkeypatch.setattr(auth.requests, "get",
                        lambda *a, **k: Resp(200, {"keys": [_JWK]}))
    monkeypatch.setattr(auth.requests, "post", lambda *a, **k: Resp(200))
    return monkeypatch


def call(token):
    c = base.flask_app.test_client()
    return c.get("/api/v1/transactions", headers={"Authorization": f"Bearer {token}"})


def test_valid_rs256_token_ok(rs):
    assert call(tok()).status_code == 200


def test_wrong_audience_401(rs):
    assert call(tok(aud="t10-guardrail-proxy")).status_code == 401


def test_wrong_issuer_401(rs):
    assert call(tok(iss="https://evil.example")).status_code == 401


def test_expired_401(rs):
    r = call(tok(exp=int(time.time()) - 60))
    assert r.status_code == 401 and r.get_json()["error"] == "TOKEN_EXPIRED"


def test_missing_sub_401(rs):
    claims = {"iss": ISS, "aud": AUD, "exp": int(time.time()) + 900}
    t = jwt.encode(claims, _PRIV_PEM, algorithm="RS256", headers={"kid": KID})
    assert call(t).status_code == 401


def test_hs256_token_rejected_in_rs256_mode(rs):
    t = jwt.encode({"sub": "u", "iss": ISS, "aud": AUD,
                    "exp": int(time.time()) + 900}, "x" * 40, algorithm="HS256")
    assert call(t).status_code == 401


def test_alg_none_rejected(rs):
    t = jwt.encode({"sub": "u", "iss": ISS, "aud": AUD,
                    "exp": int(time.time()) + 900}, key=None, algorithm="none")
    assert call(t).status_code == 401


def test_unknown_kid_401(rs):
    t = jwt.encode({"sub": "u", "iss": ISS, "aud": AUD,
                    "exp": int(time.time()) + 900}, _PRIV_PEM,
                   algorithm="RS256", headers={"kid": "attacker-key"})
    assert call(t).status_code == 401


def test_signed_by_other_key_401(rs):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = other.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    t = jwt.encode({"sub": "u", "iss": ISS, "aud": AUD,
                    "exp": int(time.time()) + 900}, pem,
                   algorithm="RS256", headers={"kid": KID})
    assert call(t).status_code == 401


def test_revoked_token_401(rs):
    rs.setattr(auth.requests, "post", lambda *a, **k: Resp(401))
    r = call(tok())
    assert r.status_code == 401 and r.get_json()["error"] == "TOKEN_REVOKED"


def test_revocation_service_down_fails_closed_503(rs):
    def boom(*a, **k):
        raise auth.requests.ConnectionError("down")
    rs.setattr(auth.requests, "post", boom)
    assert call(tok()).status_code == 503


def test_jwks_unreachable_fails_closed_503(rs):
    def boom(*a, **k):
        raise auth.requests.ConnectionError("down")
    rs.setattr(auth.requests, "get", boom)
    assert call(tok()).status_code == 503
