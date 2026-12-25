"""JIT test: staff_01 requests, supervisor_01 approves, staff_01 gets the JIT token,
then ledger-adjust.

Put this file in the project folder (next to staff_01.pem and dev_supervisor_01.pem) and run:
    python jit_test.py
Passwords are typed at hidden prompts. No token or password is printed.
"""
import getpass
import sys

import requests

sys.path.insert(0, "scripts")
from get_token import get_token  # noqa: E402

T1 = "https://cadt-icam-t1.tail838181.ts.net"
CA = "certs/t1_ca_cert.pem"
API = "http://100.118.168.26:5001"
ACCOUNT_ID = "813efe69-679c-4f9d-ad7c-1328f647274d"  # citizen_01's first account


def post(step, url, token, body, verify=True):
    r = requests.post(
        url, headers={"Authorization": f"Bearer {token}"}, json=body, verify=verify, timeout=90
    )
    shown = "(token hidden)" if "elevation_token" in r.text else r.text[:400]
    print(f"{step}: HTTP {r.status_code} {shown}")
    if not r.ok:
        sys.exit(f"Stopped at {step}.")
    return r.json()


staff = get_token(T1, CA, "staff_01", getpass.getpass("staff_01 password: "), "staff_01.pem")
boss = get_token(
    T1, CA, "supervisor_01", getpass.getpass("supervisor_01 password: "), "dev_supervisor_01.pem"
)

req = post("a) request", f"{T1}/api/v1/pam/request", staff,
           {"role": "db_operator", "ticket_id": "CHG-1001"}, CA)
rid = req.get("request_id") or req.get("id")
if not rid:
    sys.exit("No request ID in the reply above. Send it to Claude.")

post("b) approve", f"{T1}/api/v1/pam/approve-hitl", boss, {"request_id": rid}, CA)
jit = post(
    "c) elevate", f"{T1}/api/v1/pam/elevate", staff, {"request_id": rid}, CA
)["elevation_token"]

post("d) ledger-adjust", f"{API}/api/v1/admin/ledger-adjust", jit,
     {"account_id": ACCOUNT_ID, "new_balance": "100.00", "reason": "JIT test CHG-1001"})
