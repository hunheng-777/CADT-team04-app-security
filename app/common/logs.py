"""Structured JSON logs (for Team 7). One JSON object per line.

Never log tokens, passwords, or personal data (National ID, balances).
Sending these lines to T7's syslog-ng over TLS is still TODO (we need their address/format).
"""

import json
import logging
import sys
import uuid
from datetime import datetime, timezone

from flask import current_app, g, has_app_context, has_request_context, request

from . import config, t7

_logger = logging.getLogger("t4")
_ready = False


def _setup():
    global _ready
    if _ready:
        return
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    handlers = [logging.StreamHandler(sys.stdout)]
    log_dir = config.get("LOG_DIR")
    if log_dir:
        folder = config.path("LOG_DIR", "logs")
        folder.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(folder / "t4-app.log"))
    for h in handlers:
        h.setFormatter(logging.Formatter("%(message)s"))
        _logger.addHandler(h)
    _ready = True


def log_event(event, result="ok", level="info", **fields):
    _setup()
    now = datetime.now(timezone.utc)
    service = current_app.config.get("T4_SERVICE", "t4") if has_app_context() else "t4"
    data = {
        "timestamp": now.isoformat(timespec="milliseconds"),
        "service": service,
        "event": event,
        "result": result,
        # unique; T7 uses it to de-duplicate
        "event_id": f"t4-{service}-{now:%Y%m%d}-{uuid.uuid4().hex[:12]}",
    }
    if has_request_context():
        claims = g.get("claims")
        data["request_id"] = g.get("request_id")
        data["source_ip"] = request.remote_addr
        data["user"] = claims.get("sub") if claims else None
        data["http_method"] = request.method
        data["endpoint"] = (
            request.path
        )  # path only, never the query string (may hold personal data)
        port = request.environ.get("SERVER_PORT")
        if port and str(port).isdigit():
            data["dst_port"] = int(port)
    data.update(fields)
    getattr(_logger, level)(json.dumps(data, default=str))
    t7.maybe_export(data)
