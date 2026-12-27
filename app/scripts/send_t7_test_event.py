"""Sends ONE test event to Team 7's collector (T7 asked for "a test event, such as your SQLi
test, and its event_id").
Run it from the machine with the Tailscale IP T7 allows, after the certificates are in certs/
(see README).

    python scripts/send_t7_test_event.py              # sends a SQLi-style event, prints event_id
    python scripts/send_t7_test_event.py --dry-run    # only prints the event, sends nothing
"""

import argparse
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import config, t7  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--dry-run", action="store_true")
ap.add_argument(
    "--src-ip", default="203.0.113.50", help="pretend attacker IP (documentation address)"
)
args = ap.parse_args()

now = datetime.now(timezone.utc)
record = {
    "timestamp": now.isoformat(timespec="milliseconds"),
    "service": "banking-api",
    "event": "input_rejected",
    "result": "400",
    "event_id": f"t4-test-{now:%Y%m%d}-{uuid.uuid4().hex[:12]}",
    "source_ip": args.src_ip,
    "http_method": "GET",
    "endpoint": "/api/v1/accounts/lookup",
    "dst_port": 5001,
    "attack": "sqli",
    "fields": ["account_no"],
    "request_id": "t4-t7-test",
}
event = t7.to_t7_event(record)
event["reason"], event["rule_id"] = "sqli_attempt", "SQLI-PARAM"
print("event_id:", event["event_id"])
print(t7.frame(event, config.get("T7_HOSTNAME", "t4")).decode("utf-8"))
if not args.dry_run:
    t7.exporter_from_config().send_now(event)
    print("Sent. Give T7 this event_id:", event["event_id"])
