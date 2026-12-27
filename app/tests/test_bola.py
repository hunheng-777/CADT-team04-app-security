"""Object-level authorization: a user can never touch another user's records."""

import sqlite3

from tests.helpers import bearer, make_token

ALICE = bearer(make_token(sub="citizen_01"))
BOB = bearer(make_token(sub="citizen_02"))


def test_account_of_another_user_is_forbidden(banking):
    acc = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    assert banking.get(f"/api/v1/accounts/{acc['id']}", headers=ALICE).status_code == 200
    assert banking.get(f"/api/v1/accounts/{acc['id']}", headers=BOB).status_code == 403
    assert (
        banking.get(
            "/api/v1/transactions", headers=BOB, query_string={"account_id": acc["id"]}
        ).status_code
        == 403
    )
    r = banking.post(
        "/api/v1/transfers",
        headers=BOB,
        json={"from_account_id": acc["id"], "to_account_no": "100000000000", "amount": "1.00"},
    )
    assert r.status_code == 403
    assert banking.get("/api/v1/accounts", headers=BOB).get_json() == {"accounts": []}


def _seed(citizen, app_id, owner):
    path = citizen.application.config["T4_DB_PATH"]
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO applications (id, owner, title, status, created_at)"
        " VALUES (?, ?, 'Scholarship', 'SUBMITTED', 'now')",
        (app_id, owner),
    )
    conn.commit()
    conn.close()


def test_application_of_another_user_is_forbidden(citizen):
    _seed(citizen, "APP-1001", "citizen_02")
    _seed(citizen, "APP-2001", "citizen_01")
    assert citizen.get("/api/v1/applications/APP-2001", headers=ALICE).status_code == 200
    assert citizen.get("/api/v1/applications/APP-1001", headers=ALICE).status_code == 403
    assert citizen.delete("/api/v1/applications/APP-1001", headers=ALICE).status_code == 403
    assert citizen.delete("/api/v1/applications/APP-2001", headers=ALICE).status_code == 204
    assert citizen.get("/api/v1/applications/APP-2001", headers=ALICE).status_code == 404


def test_lookup_needs_staff_role(citizen):
    r = citizen.get(
        "/api/v1/citizens/lookup", headers=ALICE, query_string={"national_id": "123456789"}
    )
    assert r.status_code == 403
