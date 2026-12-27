"""Gets a 15-minute T1 access token using T1's 2-step login (password, then an Ed25519-signed
challenge).

Usage (PowerShell, from the project folder, .venv active):
    python scripts/get_token.py --key dev_citizen_01.pem   # asks for the password
    python scripts/get_token.py --user staff_01 --key staff_01.pem

The password is typed at a prompt (hidden) and never saved. The private key (.pem) stays on
your machine:
never commit it and never paste it into a chat. Prints ONLY the token, so you can paste it
into the portal.
"""

import argparse
import base64
import getpass
import sys
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import config  # noqa: E402


def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def get_token(base, verify, username, password, key_path, sig_format="b64std", sign="text"):
    """T1 API, confirmed by Team 1: login -> {"challenge": "<43-char string>"};
    mfa {"challenge", "signature"} -> token.
    Sign challenge.encode("utf-8") (the TEXT, not decoded), signature = standard base64 with
    padding.
    The other encodings stay available as options in case T1 changes something."""
    base = base.rstrip("/")
    r1 = requests.post(
        f"{base}/api/v1/auth/login",
        json={"username": username, "password": password},
        verify=verify,
        timeout=10,
    )
    if r1.status_code != 200:
        raise SystemExit(f"Step 1 (login) failed: HTTP {r1.status_code} {r1.text[:200]}")
    challenge = r1.json()["challenge"]
    key = load_pem_private_key(Path(key_path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("The key file is not an Ed25519 private key.")
    message = _b64url_decode(challenge) if sign == "bytes" else challenge.encode()
    raw = key.sign(message)  # you have about 60 seconds
    if sig_format == "hex":
        signature = raw.hex()
    elif sig_format == "b64":
        signature = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    else:
        signature = base64.b64encode(raw).decode()  # standard base64 with padding (T1's format)
    r2 = requests.post(
        f"{base}/api/v1/auth/mfa",
        json={"challenge": challenge, "signature": signature},
        verify=verify,
        timeout=10,
    )
    if r2.status_code != 200:
        raise SystemExit(
            f"Step 2 (MFA) failed with --sig {sig_format} --sign {sign}: "
            f"HTTP {r2.status_code} {r2.text[:300]}"
        )
    body = r2.json()
    return body if isinstance(body, str) else body["access_token"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default="citizen_01")
    ap.add_argument(
        "--key",
        help="Ed25519 private key file (default: <user>.pem;"
        " for citizen_01 use dev_citizen_01.pem)",
    )
    ap.add_argument(
        "--base", default=config.get("T1_BASE_URL", "https://cadt-icam-t1.tail838181.ts.net")
    )
    ap.add_argument("--ca", default=str(config.path("T1_CA_CERT", "certs/t1_ca_cert.pem")))
    ap.add_argument(
        "--sig",
        choices=["b64std", "b64", "hex"],
        default="b64std",
        help="signature encoding (default b64std = standard base64, as T1 confirmed)",
    )
    ap.add_argument(
        "--sign",
        choices=["text", "bytes"],
        default="text",
        help="sign the challenge text (default, as T1 confirmed) or the decoded bytes",
    )
    args = ap.parse_args()
    pw = getpass.getpass(f"Password for {args.user}: ")
    print(
        get_token(
            args.base, args.ca, args.user, pw, args.key or f"{args.user}.pem", args.sig, args.sign
        )
    )
