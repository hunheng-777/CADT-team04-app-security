"""One-off: resend events T7 missed, read from logs/t4-app.log. Run from the project folder.

    python resend_t7.py          # only shows what would be sent
    python resend_t7.py --send   # sends it
"""
import json
import sys
from pathlib import Path

from common import t7

LOG = Path("logs/t4-app.log")
BEFORE = "2026-12-24T16:42"      # T7 already has everything from this time on (UTC)
REAL_SOURCE = "100.118.168.26"   # skips entries written by automated tests

events = []
for line in LOG.read_text(encoding="utf-8", errors="replace").splitlines():
    try:
        data = json.loads(line[line.index("{"):])
    except ValueError:
        continue
    if data.get("source_ip") != REAL_SOURCE or data.get("timestamp", "9") >= BEFORE:
        continue
    event = t7.to_t7_event(data)
    if event:
        events.append(event)

for e in events:
    print(e["event_time"], e["rule_id"], e["event_id"])
print(f"{len(events)} event(s) found.")

if "--send" in sys.argv and events:
    exporter = t7.exporter_from_config()
    for i in range(0, len(events), 100):
        exporter.send_frames([t7.frame(e, exporter.hostname) for e in events[i:i + 100]])
    print("Sent. Ask T7 to confirm.")
