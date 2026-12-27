"""T7 log export: event mapping, RFC 5425/5424 framing, and delivery over mutual TLS 1.3 to a
fake collector."""

import datetime
import json
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from common import t7
from tests.helpers import bearer, make_token, tampered

BOM = b"\xef\xbb\xbf"
REQUIRED = {"event_id", "event_time", "action", "src_ip", "dst_ip"}
ACTIONS = {"allow", "accept", "deny", "drop", "reject", "block"}


# ---------- a tiny PKI and a fake T7 collector ----------
def _write(path, cert=None, key=None):
    if cert is not None:
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


def make_pki(folder):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-t7-ca")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    def leaf(name, usage, san):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        )
        if san:
            cert = cert.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
            )
        return cert.sign(ca_key, hashes.SHA256()), key

    files = {
        n: folder / n for n in ("ca.crt", "server.crt", "server.key", "client.crt", "client.key")
    }
    _write(files["ca.crt"], ca)
    s_cert, s_key = leaf("t7-logging.test", ExtendedKeyUsageOID.SERVER_AUTH, "t7-logging.test")
    c_cert, c_key = leaf("t4-log-exporter", ExtendedKeyUsageOID.CLIENT_AUTH, None)
    _write(files["server.crt"], cert=s_cert)
    _write(files["server.key"], key=s_key)
    _write(files["client.crt"], cert=c_cert)
    _write(files["client.key"], key=c_key)
    return files


class Collector:
    """Accepts mutual-TLS-1.3 connections, parses octet-counting frames, keeps the events."""

    def __init__(self, files, port=0, max_tls=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2 if max_tls else ssl.TLSVersion.TLSv1_3
        if max_tls:
            ctx.maximum_version = max_tls
        ctx.verify_mode = ssl.CERT_REQUIRED  # client certificate is mandatory
        ctx.load_verify_locations(str(files["ca.crt"]))
        ctx.load_cert_chain(str(files["server.crt"]), str(files["server.key"]))
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.events, self.messages = [], []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            tls = self.ctx.wrap_socket(conn, server_side=True)
            tls.settimeout(2)
            buf = b""
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                buf += chunk
            while buf:
                space = buf.index(b" ")
                length = int(buf[:space])
                start = space + 1
                end = start + length
                message, buf = buf[start:end], buf[end:]
                assert len(message) == length
                self.messages.append(message)
                header, bom, body = message.partition(BOM)
                assert bom == BOM and header.startswith(b"<") and b">1 " in header
                self.events.append(json.loads(body.decode("utf-8")))
        except (ssl.SSLError, OSError, socket.timeout):
            pass

    def wait_for(self, count, timeout=5):
        end = time.time() + timeout
        while time.time() < end and len(self.events) < count:
            time.sleep(0.05)
        return self.events

    def close(self):
        self.sock.close()


def make_exporter(files, collector, **kw):
    return t7.Exporter(
        "127.0.0.1",
        collector.port,
        "t7-logging.test",
        str(files["ca.crt"]),
        str(files["client.crt"]),
        str(files["client.key"]),
        retry_delay=0.2,
        **kw,
    )


@pytest.fixture
def pki(tmp_path):
    return make_pki(tmp_path)


def sample_record(**over):
    rec = {
        "timestamp": "2026-12-15T03:00:00.123+00:00",
        "service": "banking-api",
        "event": "input_rejected",
        "result": "400",
        "event_id": "t4-banking-api-20261215-abc123",
        "request_id": "r1",
        "source_ip": "203.0.113.50",
        "user": "citizen_01",
        "http_method": "GET",
        "endpoint": "/api/v1/accounts/lookup",
        "dst_port": 5001,
        "attack": "sqli",
        "fields": ["account_no"],
    }
    rec.update(over)
    return rec


# ---------- mapping and framing ----------
def test_sqli_rejection_maps_to_t7_block_event():
    ev = t7.to_t7_event(sample_record(attack="sqli"))
    assert REQUIRED <= set(ev) and ev["action"] in ACTIONS
    assert ev["schema"] == "t7.fwlog.v1" and ev["source_team"] == "t4"
    assert ev["event_time"] == "2026-12-15T03:00:00.123Z"
    assert (ev["action"], ev["rule_id"], ev["reason"], ev["http_status"]) == (
        "block",
        "SQLI-PARAM",
        "sqli_attempt",
        400,
    )
    assert ev["endpoint"] == "/api/v1/accounts/lookup" and ev["http_method"] == "GET"
    # fields that match T7's sample-event.json
    assert (ev["device"], ev["protocol"], ev["direction"]) == ("t4-banking-api", "tcp", "inbound")
    assert (
        ev["rule_name"] == "Parameterized query rejected injection payload"
        and ev["user_id"] == "citizen_01"
    )
    assert "user" not in ev


def test_events_t7_does_not_need_are_skipped():
    assert t7.to_t7_event(sample_record(event="http_request")) is None
    assert t7.to_t7_event(sample_record(event_id=None)) is None


def test_every_mapped_event_uses_an_allowed_action():
    for name, (action, rule_id, rule_name, _reason) in t7.EVENT_MAP.items():
        assert action in ACTIONS and rule_id and rule_name, name


def test_frame_is_octet_counted_rfc5424_with_bom():
    ev = t7.to_t7_event(sample_record())
    data = t7.frame(ev)
    length, _, message = data.partition(b" ")
    assert int(length) == len(message)
    assert message.startswith(
        b"<132>1 2026-12-15T03:00:00.123Z t4 t4-api - fwlog - " + BOM
    )  # 16*8 + severity 4
    assert json.loads(message.split(BOM, 1)[1])["event_id"] == "t4-banking-api-20261215-abc123"


def test_no_secrets_in_mapped_event():
    rec = sample_record(
        event="ledger_adjusted", ticket="CHG-1", approved_by="supervisor_01", jti="abc"
    )
    text = json.dumps(t7.to_t7_event(rec))
    assert "eyJ" not in text and "Bearer" not in text and "password" not in text.lower()


# ---------- delivery over mutual TLS 1.3 ----------
def test_delivery_over_mutual_tls(pki):
    col = Collector(pki)
    exp = make_exporter(pki, col).start()
    for i in range(3):
        exp.submit(t7.to_t7_event(sample_record(event_id=f"t4-x-{i}")))
    assert exp.wait_idle()
    assert [e["event_id"] for e in col.wait_for(3)] == ["t4-x-0", "t4-x-1", "t4-x-2"]
    exp.stop()
    col.close()


def test_event_is_resent_with_same_event_id_when_collector_is_down(pki):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    placeholder = type("C", (), {"port": port})()
    exp = make_exporter(pki, placeholder).start()
    exp.submit(t7.to_t7_event(sample_record(event_id="t4-retry-1")))
    end = time.time() + 8  # Windows needs longer than Linux to report a refused connection
    while exp.failures < 1 and time.time() < end:
        time.sleep(0.1)
    assert exp.failures >= 1  # the collector is down: sending fails and is retried
    col = Collector(pki, port=port)  # collector comes up
    assert exp.wait_idle(8)
    assert [e["event_id"] for e in col.wait_for(1)] == ["t4-retry-1"]
    exp.stop()
    col.close()


def test_tls_1_2_only_collector_is_refused(pki):
    col = Collector(pki, max_tls=ssl.TLSVersion.TLSv1_2)
    exp = make_exporter(pki, col).start()
    exp.submit(t7.to_t7_event(sample_record()))
    time.sleep(1)
    assert exp.failures >= 1 and col.events == []  # we never fall back below TLS 1.3
    exp.stop()
    col.close()


def test_exporter_rejects_collector_with_wrong_name(pki):
    col = Collector(pki)
    bad = t7.Exporter(
        "127.0.0.1",
        col.port,
        "evil.example",
        str(pki["ca.crt"]),
        str(pki["client.crt"]),
        str(pki["client.key"]),
        retry_delay=0.2,
    ).start()
    bad.submit(t7.to_t7_event(sample_record()))
    time.sleep(1)
    assert bad.failures >= 1 and col.events == []  # server certificate name must match
    bad.stop()
    col.close()


# ---------- end to end: a real attack on the real API reaches the collector ----------
def test_sqli_attack_on_api_reaches_t7(pki, banking, monkeypatch):
    col = Collector(pki)
    monkeypatch.setenv("T7_ENABLE", "1")
    monkeypatch.setenv("T7_HOST", "127.0.0.1")
    monkeypatch.setenv("T7_PORT", str(col.port))
    monkeypatch.setenv("T7_SERVER_NAME", "t7-logging.test")
    monkeypatch.setenv("T7_CA_CERT", str(pki["ca.crt"]))
    monkeypatch.setenv("T7_CLIENT_CERT", str(pki["client.crt"]))
    monkeypatch.setenv("T7_CLIENT_KEY", str(pki["client.key"]))
    monkeypatch.setattr(t7, "_exporter", None)
    payload = "' OR 1=1 --"
    h = bearer(make_token())
    assert (
        banking.get(
            "/api/v1/accounts/lookup", headers=h, query_string={"account_no": payload}
        ).status_code
        == 400
    )
    assert (
        banking.get("/api/v1/accounts", headers=bearer(tampered(make_token()))).status_code == 401
    )
    acc = banking.post("/api/v1/accounts", headers=h, json={"currency": "USD"}).get_json()
    banking.get(
        "/api/v1/transactions", headers=h, query_string={"account_id": acc["id"], "memo": payload}
    )
    t7._exporter.wait_idle()
    events = col.wait_for(4)
    by_rule = {e["rule_id"]: e for e in events}
    assert {"SQLI-PARAM", "JWT-INVALID", "BANK-ACCOUNT-NEW"} <= set(by_rule)
    assert (
        len([e for e in events if e["rule_id"] == "SQLI-PARAM"]) == 2
    )  # rejected one + neutralised one
    assert all(REQUIRED <= set(e) and e["source_team"] == "t4" for e in events)
    assert len({e["event_id"] for e in events}) == len(events)
    assert payload not in json.dumps(events) and "Bearer" not in json.dumps(
        events
    )  # attack text never sent
    t7._exporter.stop()
    col.close()
