"""audit_logger.py - append-only structured JSON logs for Team 7.
Never log raw National IDs, tokens, or stack traces.
"""
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

AUDIT_LOG_PATH = os.environ.get("AUDIT_LOG_PATH", "logs/audit.jsonl")
COMPONENT = "t4-appsec-backend"
_lock = threading.Lock()

# Keys that must never reach the log file
FORBIDDEN_KEYS = {
    "national_id", "nid", "token", "authorization", "password", "secret",
    "plaintext", "ciphertext", "balance", "x-service-token", "jwt",
}


def _clean(details):
    """Drop sensitive keys (recursive) so secrets can't leak into logs."""
    if isinstance(details, dict):
        return {
            k: _clean(v) for k, v in details.items()
            if str(k).lower() not in FORBIDDEN_KEYS
        }
    if isinstance(details, list):
        return [_clean(v) for v in details]
    if isinstance(details, str):
        return details[:200]          # cap length
    return details


def log_event(event, severity="INFO", request_id=None, actor_sub=None,
              client_ip=None, status_code=None, details=None):
    record = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": COMPONENT,
        "event": event,
        "severity": severity,
        "request_id": request_id,
        "actor_sub": actor_sub,
        "client_ip": client_ip,
        "status_code": status_code,
        "details": _clean(details or {}),
    }
    line = json.dumps(record, ensure_ascii=True) + "\n"
    Path(AUDIT_LOG_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        # O_APPEND = every write goes to the end, never overwrites
        fd = os.open(AUDIT_LOG_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
