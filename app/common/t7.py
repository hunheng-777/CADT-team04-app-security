"""Exports security events to Team 7's central collector.

T7's rules: TLS 1.3 with mutual TLS only (no plain TCP); RFC 5425 octet-counting framing,
each frame is
"<len> <RFC 5424 message>"; the message body is a UTF-8 BOM followed by ONE JSON object
(schema t7.fwlog.v1).

Events go into a queue and a background thread sends them, so a slow or offline collector
never slows an API call.
Every event is ALSO written to our local log, which is the backup. An event keeps the same
event_id when resent.
Never put card numbers, National IDs, passwords, raw JWTs or request bodies in an event.
"""

import json
import queue
import socket
import ssl
import sys
import threading

from . import config

SCHEMA = "t7.fwlog.v1"
BOM = b"\xef\xbb\xbf"

# our event name -> (T7 action, rule_id, rule_name, reason).
# reason None = use the 'reason' we logged.
# Only these events go to T7 (blocked attacks, auth failures, sensitive operations, errors).
SQLI_RULE_NAME = "Parameterized query rejected injection payload"  # same wording as T7's sample
EVENT_MAP = {
    "input_rejected": (
        "block",
        "INPUT-VALIDATION",
        "Input validation rejected the request",
        "input_validation_failed",
    ),
    "sqli_neutralized": ("block", "SQLI-PARAM", SQLI_RULE_NAME, "sqli_attempt"),
    "token_rejected": ("deny", "JWT-INVALID", "JWT failed validation", None),
    "auth_failed": ("deny", "AUTH-FAILED", "Authentication failed", None),
    "access_denied": ("deny", "RBAC-DENY", "Token valid but role or token type not allowed", None),
    "bola_blocked": (
        "block",
        "BOLA-OWNER-CHECK",
        "Access to another user's record blocked",
        "object_owner_mismatch",
    ),
    "portal_login": ("allow", "PORTAL-LOGIN", "Portal sign-in", "login_success"),
    "account_created": ("allow", "BANK-ACCOUNT-NEW", "Bank account created", "account_created"),
    "transfer_completed": (
        "allow",
        "BANK-TRANSFER",
        "Money transfer completed",
        "transfer_completed",
    ),
    "ledger_adjusted": (
        "allow",
        "ADMIN-LEDGER",
        "Privileged ledger adjustment (JIT token)",
        "ledger_adjusted",
    ),
    "profile_saved": ("allow", "CITIZEN-RECORD", "Citizen profile saved", "profile_saved"),
    "citizen_lookup": (
        "allow",
        "CITIZEN-LOOKUP",
        "Citizen lookup by National ID index",
        "citizen_lookup",
    ),
    "application_deleted": (
        "allow",
        "APP-DELETE",
        "Application deleted by its owner",
        "application_deleted",
    ),
    "crypto_unavailable": (
        "reject",
        "CRYPTO-DOWN",
        "Encryption service unavailable",
        "encryption_service_unavailable",
    ),
    "unhandled_error": ("reject", "APP-ERROR", "Unhandled application error", "unhandled_error"),
}
SEVERITY = {
    "allow": 6,
    "accept": 6,
    "deny": 4,
    "drop": 4,
    "block": 4,
    "reject": 3,
}  # syslog severities
FACILITY_LOCAL0 = 16


def to_t7_event(data):
    """Convert one of our log records into a t7.fwlog.v1 event, or None if T7 does not need it."""
    rule = EVENT_MAP.get(data.get("event"))
    if rule is None or not data.get("event_id"):
        return None
    action, rule_id, rule_name, reason = rule
    if data.get("attack") == "sqli":  # input that looks like SQL injection (see common/security.py)
        rule_id, rule_name, reason = "SQLI-PARAM", SQLI_RULE_NAME, "sqli_attempt"
    service = data.get("service") or "t4"
    event = {
        "schema": SCHEMA,
        "event_id": data["event_id"],
        "event_time": data["timestamp"].replace("+00:00", "Z"),
        "source_team": "t4",
        "device": service if service.startswith("t4") else f"t4-{service}",
        "action": action,
        "protocol": "tcp",
        "direction": "inbound",
        "src_ip": data.get("source_ip") or "127.0.0.1",
        "dst_ip": config.get("T7_DST_IP", "100.118.168.26"),
        "rule_id": rule_id,
        "rule_name": rule_name,
        "reason": reason or str(data.get("reason") or data["event"]),
        "service": service,
    }
    optional = {
        "dst_port": data.get("dst_port"),
        "http_method": data.get("http_method"),
        "endpoint": data.get("endpoint"),
        "user_id": data.get("user"),
        "request_id": data.get("request_id"),
        "ticket": data.get("ticket"),
        "approved_by": data.get("approved_by"),
        "elevated_role": data.get("elevated_role"),
        "jti": data.get("jti"),
        "invalid_fields": data.get("fields"),
    }
    event.update({k: v for k, v in optional.items() if v is not None})
    if str(data.get("result", "")).isdigit():
        event["http_status"] = int(data["result"])
    return event


def frame(event, hostname="t4"):
    """RFC 5425 octet-counting frame: b'<len> ' + RFC 5424 message (header + BOM + JSON)."""
    pri = FACILITY_LOCAL0 * 8 + SEVERITY.get(event["action"], 6)
    header = f"<{pri}>1 {event['event_time']} {hostname} t4-api - fwlog - "
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    message = header.encode("ascii") + BOM + body
    return str(len(message)).encode("ascii") + b" " + message


class Exporter:
    def __init__(
        self,
        host,
        port,
        server_name,
        ca,
        cert,
        key,
        hostname="t4",
        queue_size=10000,
        retry_delay=1.0,
    ):
        self.host, self.port, self.server_name = host, int(port), server_name
        self.ca, self.cert, self.key, self.hostname = ca, cert, key, hostname
        self.q = queue.Queue(maxsize=queue_size)
        self.retry_delay = retry_delay
        self.sent = self.failures = self.dropped = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="t7-exporter", daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)

    def submit(self, event):
        try:
            self.q.put_nowait(event)  # never blocks the request
        except queue.Full:
            self.dropped += 1  # still in the local log file

    def wait_idle(self, timeout=5.0):
        """For tests and scripts: wait until everything queued was sent."""
        done = threading.Event()
        threading.Thread(target=lambda: (self.q.join(), done.set()), daemon=True).start()
        return done.wait(timeout)

    def _context(self):
        ctx = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT
        )  # verifies the server certificate and hostname
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(self.ca)
        ctx.load_cert_chain(self.cert, self.key)  # our client certificate (mutual TLS)
        return ctx

    def send_frames(self, frames):
        raw = socket.create_connection((self.host, self.port), timeout=10)
        sock = self._context().wrap_socket(raw, server_hostname=self.server_name)
        try:
            sock.sendall(b"".join(frames))
            sock.settimeout(
                0.3
            )  # in TLS 1.3 a rejected client certificate only shows up on the next read
            try:
                sock.recv(1)
            except socket.timeout:
                pass
        finally:
            sock.close()

    def send_now(self, event):
        self.send_frames([frame(event, self.hostname)])

    def _run(self):
        batch, delay = [], self.retry_delay
        while not self._stop.is_set():
            if not batch:
                try:
                    batch.append(self.q.get(timeout=0.5))
                except queue.Empty:
                    continue
                while len(batch) < 100:
                    try:
                        batch.append(self.q.get_nowait())
                    except queue.Empty:
                        break
            try:
                self.send_frames([frame(e, self.hostname) for e in batch])
            except (OSError, ssl.SSLError) as exc:
                self.failures += 1
                print(
                    f"[t7-export] send failed ({type(exc).__name__}); retrying in {delay:.1f}s",
                    file=sys.stderr,
                )
                self._stop.wait(delay)
                delay = min(delay * 2, 30)
                continue  # the same batch (same event_ids) is sent again
            for _ in batch:
                self.q.task_done()
            self.sent += len(batch)
            batch, delay = [], self.retry_delay


_exporter = None
_lock = threading.Lock()


def exporter_from_config():
    return Exporter(
        host=config.require("T7_HOST"),
        port=config.get("T7_PORT", "6514"),
        server_name=config.get("T7_SERVER_NAME", "t7-logging.tail838181.ts.net"),
        ca=str(config.path("T7_CA_CERT", "certs/t7-ca.crt")),
        cert=str(config.path("T7_CLIENT_CERT", "certs/t4-log-exporter.crt")),
        key=str(config.path("T7_CLIENT_KEY", "certs/t4-log-exporter.key")),
        hostname=config.get("T7_HOSTNAME", "t4"),
    )


def get_exporter():
    global _exporter
    if config.get("T7_ENABLE", "0") != "1":
        return None
    with _lock:
        if _exporter is None:
            _exporter = exporter_from_config().start()
    return _exporter


def maybe_export(data):
    """Called for every log record. Must never raise: logging cannot break a request."""
    try:
        exp = get_exporter()
        if exp is None:
            return
        event = to_t7_event(data)
        if event:
            exp.submit(event)
    except Exception as exc:  # noqa: BLE001
        print(f"[t7-export] skipped an event: {type(exc).__name__}: {exc}", file=sys.stderr)
