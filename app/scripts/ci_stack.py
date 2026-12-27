"""CI-only launcher (written by M4 for the ZAP job).

Starts the same mock stack as `run_all.py --mock`, but writes a long-lived test token to a
file instead of printing it, so a scanner can use it. Never use this outside CI or local tests.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests import helpers  # noqa: E402  (makes a throw-away key pair, sets T1_TEST_PUBLIC_KEY)

TOKEN_FILE = Path(os.environ.get("ZAP_TOKEN_FILE", "scan-data/token.txt"))
TTL_SECONDS = int(os.environ.get("ZAP_TOKEN_TTL", "3600"))

env = dict(os.environ)
env.update(
    MODE="mock",
    T1_TEST_PUBLIC_KEY=os.environ["T1_TEST_PUBLIC_KEY"],
    T5_BASE_URL="http://127.0.0.1:5555",
    T5_SERVICE_TOKEN="test-token",
    T10_BASE_URL="http://127.0.0.1:8010",
)
modules = ["banking_api.app", "citizen_api.app", "portal.app", "mocks.mock_t5", "mocks.mock_t10"]
procs = [subprocess.Popen([sys.executable, "-m", m], cwd=ROOT, env=env) for m in modules]

time.sleep(2)
TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
TOKEN_FILE.write_text(helpers.make_token(sub="citizen_01", exp_in=TTL_SECONDS))
# Extra throw-away test files, so attack tokens can be built against THIS stack's key.
(TOKEN_FILE.parent / "t1_test_public.pem").write_bytes(helpers.PUBLIC_PEM)
(TOKEN_FILE.parent / "jit_token.txt").write_text(helpers.jit_token(exp_in=TTL_SECONDS))
print(f"CI stack is up. Token valid for {TTL_SECONDS} seconds.", flush=True)
try:
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    for p in procs:
        p.terminate()
