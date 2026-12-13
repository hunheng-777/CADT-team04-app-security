"""crypto_client.py - the ONLY file that talks to Team 5.
AAD = table|column|record_id (Team 5 builds it from the 3 fields we send).
"""
import base64
import os

import requests
from dotenv import load_dotenv

load_dotenv()

TEAM5_CRYPTO_URL = os.environ.get("TEAM5_CRYPTO_URL", "http://100.72.129.108:5555")
TEAM5_CRYPTO_TOKEN = os.environ.get("TEAM5_CRYPTO_TOKEN", "")
USE_MOCK = os.environ.get("USE_MOCK_CRYPTO", "false").lower() == "true"
TIMEOUT = 5  # seconds - never call another service without a timeout


class CryptoError(Exception):
    """Team 5 unreachable or returned an unexpected error."""


class TamperError(CryptoError):
    """Ciphertext tampered or AAD mismatch (Team 5 returned 400)."""


# ---------- mock mode (offline unit tests ONLY, not real security) ----------
def _mock_encrypt(table, column, record_id, plaintext):
    aad = f"{table}|{column}|{record_id}"
    raw = base64.urlsafe_b64encode(f"{aad}::{plaintext}".encode()).decode()
    return "mock:" + raw


def _mock_decrypt(table, column, record_id, ciphertext):
    try:
        raw = base64.urlsafe_b64decode(ciphertext[5:].encode()).decode()
        aad, plaintext = raw.split("::", 1)
    except Exception:
        raise TamperError("mock tamper")
    if aad != f"{table}|{column}|{record_id}":
        raise TamperError("mock aad mismatch")
    return plaintext


def _mock_blind_index(table, column, value):
    import hashlib
    return hashlib.sha256(f"{table}|{column}|{value}".encode()).hexdigest()


# ---------- real calls ----------
def _post(path, payload):
    if not TEAM5_CRYPTO_TOKEN:
        raise CryptoError("crypto token not configured")
    try:
        resp = requests.post(
            f"{TEAM5_CRYPTO_URL}{path}",
            json=payload,
            headers={"X-Service-Token": TEAM5_CRYPTO_TOKEN},
            timeout=TIMEOUT,
        )
    except requests.RequestException:
        raise CryptoError("crypto service unreachable")
    if resp.status_code == 400 and path.endswith("/decrypt"):
        raise TamperError("ciphertext tampered or AAD mismatch")
    if resp.status_code != 200:
        raise CryptoError(f"crypto service error {resp.status_code}")
    try:
        return resp.json()
    except ValueError:
        raise CryptoError("crypto service bad response")


# ---------- public API (the rest of the app only uses these 3) ----------
def encrypt(table, column, record_id, plaintext):
    if USE_MOCK:
        return _mock_encrypt(table, column, record_id, plaintext)
    data = _post("/api/v1/crypto/encrypt", {
        "plaintext": plaintext, "table": table,
        "column": column, "record_id": record_id,
    })
    return data["ciphertext"]


def decrypt(table, column, record_id, ciphertext):
    if USE_MOCK:
        return _mock_decrypt(table, column, record_id, ciphertext)
    data = _post("/api/v1/crypto/decrypt", {
        "ciphertext": ciphertext, "table": table,
        "column": column, "record_id": record_id,
    })
    return data["plaintext"]


def blind_index(table, column, value):
    if USE_MOCK:
        return _mock_blind_index(table, column, value)
    data = _post("/api/v1/crypto/blind-index", {
        "value": value, "table": table, "column": column,
    })
    return data["blind_index"]
