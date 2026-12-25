"""Client for Team 5's crypto REST API.

All three functions at the bottom match T5's Swagger page (http://100.72.129.108:5555/docs).

Rules: fail closed (never store plaintext if T5 is down). The AAD is bound by T5 from
table|column|record_id, so record_id must be the row's UUID and must never change.
"""

import requests

from . import config


class CryptoUnavailable(Exception):
    """T5 is down, rejected the request, or answered in an unexpected format."""


def _post(path, payload):
    base = config.require("T5_BASE_URL").rstrip("/")
    token = config.require("T5_SERVICE_TOKEN")
    try:
        r = requests.post(base + path, json=payload, headers={"X-Service-Token": token}, timeout=5)
    except requests.RequestException as exc:
        raise CryptoUnavailable(f"T5 unreachable: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise CryptoUnavailable(f"T5 returned HTTP {r.status_code}")
    try:
        return r.json()
    except ValueError as exc:
        raise CryptoUnavailable("T5 returned non-JSON") from exc


def _pick(data, key):
    try:
        return data[key]
    except (KeyError, TypeError) as exc:
        raise CryptoUnavailable(f"T5 response is missing '{key}'") from exc


# ---- Shapes taken from T5's Swagger (/docs) ----
# Requests: encrypt {plaintext, table, column, record_id};
#           decrypt {ciphertext, table, column, record_id};
#           blind-index {value, purpose}.  Responses are shown as a plain JSON string.
# If a response is an object instead, we also accept the obvious field name.
def _text(data, field):
    if isinstance(data, str):
        return data
    return _pick(data, field)


def encrypt(table, column, record_id, plaintext):
    data = _post(
        "/api/v1/crypto/encrypt",
        {"plaintext": plaintext, "table": table, "column": column, "record_id": str(record_id)},
    )
    return _text(data, "ciphertext")


def decrypt(table, column, record_id, ciphertext):
    data = _post(
        "/api/v1/crypto/decrypt",
        {"ciphertext": ciphertext, "table": table, "column": column, "record_id": str(record_id)},
    )
    return _text(data, "plaintext")


def blind_index(purpose, value):
    data = _post("/api/v1/crypto/blind-index", {"value": value, "purpose": purpose})
    return _text(data, "blind_index")
