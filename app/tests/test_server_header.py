"""The Server header must say "api" exactly once (no Werkzeug name or version)."""

import threading
import urllib.request

from werkzeug.serving import make_server

from common.security import ApiRequestHandler


def test_server_header_is_api_and_not_repeated(banking):
    server = make_server("127.0.0.1", 0, banking.application, request_handler=ApiRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/health"
        with urllib.request.urlopen(url) as resp:
            assert resp.headers.get_all("Server") == ["api"]
    finally:
        server.shutdown()
