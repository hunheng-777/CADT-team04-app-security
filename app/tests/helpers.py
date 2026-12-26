"""Test helpers: a fake 'Team 1' that signs tokens with our own RSA key,
plus attack-token builders (for M4).

Importing this file creates a throw-away key pair and points T1_TEST_PUBLIC_KEY at the public half,
so common/auth.py (in mock mode) trusts tokens signed here.
"""

import base64
import hashlib
import hmac
import json
import os
import tempfile
import time
import uuid
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISS = "https://auth.cadt.edu.kh"
AUD = "t4-banking-api"

_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_PEM = _private.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)

_dir = Path(tempfile.mkdtemp(prefix="t4-testkeys-"))
(_dir / "t1_test_public.pem").write_bytes(PUBLIC_PEM)
os.environ["T1_TEST_PUBLIC_KEY"] = str(_dir / "t1_test_public.pem")


def make_token(
    sub="citizen_01",
    roles=("citizen",),
    use="access",
    aud=None,
    exp_in=900,
    iss=ISS,
    signer=None,
    **extra,
):
    now = int(time.time())
    if aud is None:  # same shapes T1 documented: access token has two audiences, JIT has one
        aud = [AUD, "t10-guardrail-proxy"] if use == "access" else AUD
    payload = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "roles": list(roles),
        "iat": now,
        "exp": now + exp_in,
        "jti": str(uuid.uuid4()),
        "token_use": use,
    }
    payload.update(extra)
    return jwt.encode(payload, signer or _private, algorithm="RS256", headers={"kid": "t1-rs256-1"})


def jit_token(**overrides):
    fields = dict(
        sub="staff_01",
        roles=("staff",),
        use="jit",
        elevated_role="db_operator",
        ticket="CHG-2026-041",
        approved_by="supervisor_01",
    )
    fields.update(overrides)
    return make_token(**fields)


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def tampered(token):
    """Valid token with one changed character at the START of the signature (the last char can be
    ignored)."""
    head, payload, sig = token.split(".")
    return ".".join([head, payload, ("B" if sig[0] == "A" else "A") + sig[1:]])


def alg_none(token):
    """Same claims, header says alg=none, no signature."""
    payload = token.split(".")[1]
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{header}.{payload}."


def hs256_confusion(token):
    """Classic attack: sign with HS256 using the server's PUBLIC key as the HMAC secret."""
    payload = token.split(".")[1]
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "t1-rs256-1"}).encode())
    signing_input = f"{header}.{payload}".encode()
    sig = hmac.new(PUBLIC_PEM, signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(sig)}"
