"""Starts the Banking API, Citizen API and Portal.
  python scripts/run_all.py          -> live mode (real T1/T5/T10 from .env)
  python scripts/run_all.py --mock   -> offline mode: also starts fake T5/T10, prints test tokens
                                        and creates demo data (accounts, balances, transfers)
"""

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
env = dict(os.environ)
mock = "--mock" in sys.argv
modules = ["banking_api.app", "citizen_api.app", "portal.app"]

from common import config  # noqa: E402  (same .env as the services: host and ports)

HOST = config.get("BIND_HOST", "127.0.0.1")
BANKING = f"http://{HOST}:{config.get('BANKING_PORT', '5001')}"
CITIZEN = f"http://{HOST}:{config.get('CITIZEN_PORT', '5002')}"
PORTAL = f"http://{HOST}:{config.get('PORTAL_PORT', '8080')}"

if mock:
    from tests import helpers  # creates a throw-away RSA key pair and a test public-key file

    env.update(
        MODE="mock",
        T1_TEST_PUBLIC_KEY=os.environ["T1_TEST_PUBLIC_KEY"],
        T5_BASE_URL="http://127.0.0.1:5555",
        T5_SERVICE_TOKEN="test-token",
        T10_BASE_URL="http://127.0.0.1:8010",
    )
    modules += ["mocks.mock_t5", "mocks.mock_t10"]


def call(method, url, token, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read() or b"null")


def wait_for(urls, seconds=20):
    end = time.time() + seconds
    for url in urls:
        while True:
            try:
                urllib.request.urlopen(url, timeout=2).close()
                break
            except OSError:
                if time.time() > end:
                    return False
                time.sleep(0.3)
    return True


def seed_demo(alice, bob, staff):
    """Demo data for testing: one account per user with a balance and a few transfers."""
    existing = call("GET", f"{BANKING}/api/v1/accounts", alice)["accounts"]
    if existing:
        other = call("GET", f"{BANKING}/api/v1/accounts", bob)["accounts"]
        print("Demo data already exists.")
        print(f"citizen_01 account: {existing[0]['id']} ({existing[0]['account_no']})")
        if other:
            print(f"citizen_02 account: {other[0]['id']} ({other[0]['account_no']})")
        return
    a = call("POST", f"{BANKING}/api/v1/accounts", alice, {"currency": "USD"})
    b = call("POST", f"{BANKING}/api/v1/accounts", bob, {"currency": "USD"})
    for acc in (a, b):
        body = {"account_id": acc["id"], "new_balance": "500.00", "reason": "demo seed balance"}
        call("POST", f"{BANKING}/api/v1/admin/ledger-adjust", staff, body)
    transfers = [
        (alice, a, b, "25.50", "lunch"),
        (alice, a, b, "10.00", "rent share"),
        (bob, b, a, "5.00", "coffee"),
    ]
    for token, src, dst, amount, memo in transfers:
        body = {
            "from_account_id": src["id"],
            "to_account_no": dst["account_no"],
            "amount": amount,
            "memo": memo,
        }
        call("POST", f"{BANKING}/api/v1/transfers", token, body)
    print("Demo data created: balances 500.00 and 3 transfers.")
    print(f"citizen_01 account: {a['id']} ({a['account_no']})")
    print(f"citizen_02 account: {b['id']} ({b['account_no']})")


procs = [subprocess.Popen([sys.executable, "-m", m], cwd=ROOT, env=env) for m in modules]
if mock:
    ready = wait_for([f"{BANKING}/health", f"{CITIZEN}/health", f"{PORTAL}/health"])
    time.sleep(1)  # the fake Team 5 has no health check, give it a moment
    alice = helpers.make_token(sub="citizen_01")
    bob = helpers.make_token(sub="citizen_02")
    staff = helpers.jit_token()
    print(f"\nMock mode. Portal: {PORTAL}")
    print("Test token for citizen_01 (15 min), paste it into the portal:\n")
    print(alice)
    print()
    print("Test token for citizen_02 (15 min), a second user:\n")
    print(bob)
    print()
    print("JIT token for staff_01 (15 min), for the admin endpoint:\n")
    print(staff)
    print()
    if ready:
        try:
            seed_demo(alice, bob, staff)
        except (OSError, ValueError, KeyError) as exc:
            print(f"Demo data was not created ({type(exc).__name__}: {exc}). Restart to retry.")
    else:
        print("Services did not start in time, so no demo data was created.")
try:
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    for p in procs:
        p.terminate()
