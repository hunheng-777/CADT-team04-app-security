"""The Server header must say "api" exactly once (no Werkzeug name or version)."""

import http.client
import threading

from werkzeug.serving import make_server

from common.security import ApiRequestHandler


def test_server_header_is_api_and_not_repeated(banking):
    server = make_server("127.0.0.1", 0, banking.application, request_handler=ApiRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        assert resp.msg.get_all("Server") == ["api"]
        conn.close()
    finally:
        server.shutdown()
