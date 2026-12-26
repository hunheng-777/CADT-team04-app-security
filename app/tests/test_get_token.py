"""Checks scripts/get_token.py against a fake T1 login server that verifies the Ed25519
signature."""

import base64
import importlib.util
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask, jsonify, request
from werkzeug.serving import make_server


def test_two_step_login(tmp_path):
    key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "citizen_01.pem"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    app = Flask(__name__)

    @app.post("/api/v1/auth/login")
    def login():
        d = request.get_json()
        if d != {"username": "citizen_01", "password": "pw"}:
            return jsonify({"error": "bad"}), 401
        raw = bytes(range(32))
        ch = (
            base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        )  # like T1: 43-char base64url, only this field
        return jsonify({"challenge": ch})

    @app.post("/api/v1/auth/mfa")
    def mfa():
        d = request.get_json()
        # like T1: standard base64 signature over the challenge TEXT
        key.public_key().verify(base64.b64decode(d["signature"]), d["challenge"].encode("utf-8"))
        return jsonify("fake.jwt.token")  # the docs show a bare string

    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location(
        "get_token", Path(__file__).parent.parent / "scripts" / "get_token.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    token = mod.get_token(
        f"http://127.0.0.1:{server.server_port}", True, "citizen_01", "pw", key_file
    )
    server.shutdown()
    assert token == "fake.jwt.token"
