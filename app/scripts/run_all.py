"""Starts the Banking API, Citizen API and Portal.
  python scripts/run_all.py          -> live mode (real T1/T5/T10 from .env)
  python scripts/run_all.py --mock   -> offline mode: also starts fake T5/T10, prints a test token
"""

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
env = dict(os.environ)
mock = "--mock" in sys.argv
modules = ["banking_api.app", "citizen_api.app", "portal.app"]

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

procs = [subprocess.Popen([sys.executable, "-m", m], cwd=ROOT, env=env) for m in modules]
if mock:
    time.sleep(2)
    print("\nMock mode. Portal: http://127.0.0.1:8080")
    print("Test token for citizen_01 (15 min), paste it into the portal:\n")
    print(helpers.make_token(sub="citizen_01"))
    print()
try:
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    for p in procs:
        p.terminate()
