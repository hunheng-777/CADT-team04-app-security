"""Encryption behaviour: ciphertext in the DB, AAD binding, fail-closed when T5 is down."""

import sqlite3

from tests.helpers import bearer, jit_token, make_token

ALICE = bearer(make_token(sub="citizen_01"))
STAFF = bearer(make_token(sub="staff_01", roles=("staff",)))


def _fund(banking, account_id, amount):
    r = banking.post(
        "/api/v1/admin/ledger-adjust",
        headers=bearer(jit_token()),
        json={"account_id": account_id, "new_balance": amount, "reason": "initial funding"},
    )
    assert r.status_code == 200


def test_balance_is_ciphertext_in_database(banking):
    acc = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    _fund(banking, acc["id"], "123456.78")
    conn = sqlite3.connect(banking.application.config["T4_DB_PATH"])
    stored = conn.execute("SELECT balance_enc FROM accounts WHERE id = ?", (acc["id"],)).fetchone()[
        0
    ]
    conn.close()
    assert "123456.78" not in stored
    assert (
        banking.get("/api/v1/accounts", headers=ALICE).get_json()["accounts"][0]["balance"]
        == "123456.78"
    )


def test_ciphertext_copied_to_another_row_does_not_decrypt(banking):
    a = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    b = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    _fund(banking, a["id"], "999.00")
    conn = sqlite3.connect(banking.application.config["T4_DB_PATH"])
    enc_a = conn.execute("SELECT balance_enc FROM accounts WHERE id = ?", (a["id"],)).fetchone()[0]
    conn.execute("UPDATE accounts SET balance_enc = ? WHERE id = ?", (enc_a, b["id"]))
    conn.commit()
    conn.close()
    assert (
        banking.get(f"/api/v1/accounts/{b['id']}", headers=ALICE).status_code == 503
    )  # AAD mismatch, never a wrong value


def test_fail_closed_when_t5_is_down(banking, monkeypatch, dead_port):
    monkeypatch.setenv("T5_BASE_URL", f"http://127.0.0.1:{dead_port}")
    assert (
        banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).status_code == 503
    )
    monkeypatch.undo()
    assert banking.get("/api/v1/accounts", headers=ALICE).get_json() == {
        "accounts": []
    }  # nothing was stored


def test_national_id_is_encrypted_masked_and_searchable(citizen):
    profile = {"full_name": "Sok Dara", "email": "dara@example.com", "national_id": "123456789"}
    assert citizen.put("/api/v1/citizens/me", headers=ALICE, json=profile).status_code == 201
    conn = sqlite3.connect(citizen.application.config["T4_DB_PATH"])
    dump = " ".join(str(v) for row in conn.execute("SELECT * FROM citizens") for v in row)
    conn.close()
    assert "123456789" not in dump
    assert (
        citizen.get("/api/v1/citizens/me", headers=ALICE).get_json()["national_id"] == "*****6789"
    )
    found = citizen.get(
        "/api/v1/citizens/lookup", headers=STAFF, query_string={"national_id": "123456789"}
    )
    assert found.status_code == 200 and found.get_json()["username"] == "citizen_01"
    other = bearer(make_token(sub="citizen_02"))
    assert citizen.put("/api/v1/citizens/me", headers=other, json=profile).status_code == 409
