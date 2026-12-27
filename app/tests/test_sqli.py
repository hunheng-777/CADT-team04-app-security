"""SQL injection tests.

Layer 1: strict validation -> 400. Layer 2: parameterized queries -> safe even if text
reaches the DB.
"""

import pytest

from tests.helpers import bearer, make_token

PAYLOADS = [
    "' OR 1=1 --",
    "'; DROP TABLE accounts; --",
    '" OR ""="',
    "' UNION SELECT balance_enc FROM accounts --",
    "admin'--",
    "1; SELECT sleep(5)",
]


def _account(banking, headers):
    r = banking.post("/api/v1/accounts", headers=headers, json={"currency": "USD"})
    assert r.status_code == 201
    return r.get_json()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_free_text_reaches_db_safely(banking, payload):
    h = bearer(make_token())
    acc = _account(banking, h)
    r = banking.get(
        "/api/v1/transactions", headers=h, query_string={"account_id": acc["id"], "memo": payload}
    )
    assert r.status_code == 200 and r.get_json() == {"transactions": []}  # no error, no extra rows
    assert banking.get("/api/v1/accounts", headers=h).status_code == 200  # tables still exist


@pytest.mark.parametrize("payload", PAYLOADS)
def test_strict_fields_reject_payload_with_400(banking, payload):
    h = bearer(make_token())
    assert (
        banking.get(
            "/api/v1/accounts/lookup", headers=h, query_string={"account_no": payload}
        ).status_code
        == 400
    )
    assert (
        banking.get(
            "/api/v1/transactions", headers=h, query_string={"account_id": payload}
        ).status_code
        == 400
    )
    assert (
        banking.post("/api/v1/accounts", headers=h, json={"currency": payload}).status_code == 400
    )


@pytest.mark.parametrize("payload", PAYLOADS)
def test_citizen_api_rejects_payloads(citizen, payload):
    h = bearer(make_token())
    # A title may legally contain quotes and dashes: it is then either rejected (400)
    # or stored as plain text.
    r = citizen.post("/api/v1/applications", headers=h, json={"title": payload})
    assert r.status_code in (201, 400)
    if r.status_code == 201:
        titles = [
            a["title"]
            for a in citizen.get("/api/v1/applications", headers=h).get_json()["applications"]
        ]
        assert titles == [payload]  # stored verbatim as data, never executed
    assert citizen.get(f"/api/v1/applications/{payload}", headers=h).status_code in (400, 404)
    r = citizen.put(
        "/api/v1/citizens/me",
        headers=h,
        json={"full_name": payload, "email": "a@b.co", "national_id": "123456789"},
    )
    assert r.status_code in (201, 400)  # names may legally contain ' and -, e.g. O'Brien, Jean-Luc
    if r.status_code == 201:
        assert (
            citizen.get("/api/v1/citizens/me", headers=h).get_json()["full_name"] == payload
        )  # plain data


def test_unknown_fields_are_rejected(banking):
    r = banking.post(
        "/api/v1/accounts",
        headers=bearer(make_token()),
        json={"currency": "USD", "owner": "citizen_02"},
    )
    assert r.status_code == 400
