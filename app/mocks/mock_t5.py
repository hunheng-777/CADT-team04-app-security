"""Fake Team 5 crypto API. For tests/CI only: NOT real encryption.
Mirrors the ASSUMED request/response shapes in common/crypto_client.py.
It does enforce the AAD binding (table|column|record_id), like the real service."""

import base64
import hashlib
import hmac
import json
import os

from flask import Flask, jsonify, request


def _aad(d):
    return f"{d.get('table')}|{d.get('column')}|{d.get('record_id')}"


def create_app():
    app = Flask(__name__)

    @app.before_request
    def _check_token():
        if request.headers.get("X-Service-Token") != os.environ.get(
            "T5_SERVICE_TOKEN", "test-token"
        ):
            return jsonify({"error": "bad service token"}), 401

    @app.post("/api/v1/crypto/encrypt")
    def encrypt():
        d = request.get_json()
        blob = json.dumps({"aad": _aad(d), "pt": d["plaintext"]}).encode()
        return jsonify(
            "FAKE." + base64.urlsafe_b64encode(blob).decode()
        )  # plain JSON string, like T5

    @app.post("/api/v1/crypto/decrypt")
    def decrypt():
        d = request.get_json()
        try:
            blob = json.loads(base64.urlsafe_b64decode(d["ciphertext"].removeprefix("FAKE.")))
        except Exception:
            return jsonify({"error": "bad ciphertext"}), 400
        if blob["aad"] != _aad(d):
            return jsonify({"error": "AAD mismatch"}), 400
        return jsonify(blob["pt"])

    @app.post("/api/v1/crypto/blind-index")
    def blind_index():
        d = request.get_json()
        digest = hmac.new(
            b"fake-bidx-key", f"{d.get('purpose')}|{d['value']}".encode(), hashlib.sha256
        )
        return jsonify(digest.hexdigest())  # a plain JSON string, like T5's /docs shows

    return app


if __name__ == "__main__":
    create_app().run(port=int(os.environ.get("MOCK_T5_PORT", "5555")))
