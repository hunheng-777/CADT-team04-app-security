import os
import socket
import threading

# Set BEFORE importing the apps; real environment values win over .env
os.environ["MODE"] = "mock"
# Tests that need the T7 exporter build their own
os.environ["T7_ENABLE"] = "0"

import pytest  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from tests import helpers  # noqa: E402,F401  (creates keys, sets T1_TEST_PUBLIC_KEY)
from mocks import mock_t5, mock_t10  # noqa: E402
from banking_api.app import create_app as create_banking  # noqa: E402
from citizen_api.app import create_app as create_citizen  # noqa: E402
from portal.app import create_app as create_portal  # noqa: E402


def _serve(app):
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="session", autouse=True)
def fake_services():
    t5, t10 = _serve(mock_t5.create_app()), _serve(mock_t10.create_app())
    os.environ["T5_BASE_URL"] = f"http://127.0.0.1:{t5.server_port}"
    os.environ["T5_SERVICE_TOKEN"] = "test-token"
    os.environ["T10_BASE_URL"] = f"http://127.0.0.1:{t10.server_port}"
    yield
    t5.shutdown()
    t10.shutdown()


@pytest.fixture
def banking(tmp_path):
    app = create_banking(db_path=tmp_path / "banking.db")
    app.testing = True
    return app.test_client()


@pytest.fixture
def citizen(tmp_path):
    app = create_citizen(db_path=tmp_path / "citizen.db")
    app.testing = True
    return app.test_client()


@pytest.fixture
def portal():
    app = create_portal()
    app.testing = True
    return app.test_client()


@pytest.fixture
def dead_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
