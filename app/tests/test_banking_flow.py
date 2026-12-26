from tests.helpers import bearer, jit_token, make_token

ALICE = bearer(make_token(sub="citizen_01"))
BOB = bearer(make_token(sub="citizen_02"))


def test_transfer_moves_money_and_checks_funds(banking):
    a = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    b = banking.post("/api/v1/accounts", headers=BOB, json={"currency": "USD"}).get_json()
    banking.post(
        "/api/v1/admin/ledger-adjust",
        headers=bearer(jit_token()),
        json={"account_id": a["id"], "new_balance": "100.00", "reason": "initial funding"},
    )
    ok = banking.post(
        "/api/v1/transfers",
        headers=ALICE,
        json={
            "from_account_id": a["id"],
            "to_account_no": b["account_no"],
            "amount": "30.25",
            "memo": "rent",
        },
    )
    assert ok.status_code == 200 and ok.get_json()["from_balance"] == "69.75"
    assert banking.get(f"/api/v1/accounts/{b['id']}", headers=BOB).get_json()["balance"] == "30.25"
    too_much = banking.post(
        "/api/v1/transfers",
        headers=ALICE,
        json={"from_account_id": a["id"], "to_account_no": b["account_no"], "amount": "500.00"},
    )
    assert too_much.status_code == 409
    assert (
        banking.get(f"/api/v1/accounts/{a['id']}", headers=ALICE).get_json()["balance"] == "69.75"
    )
    txs = banking.get(
        "/api/v1/transactions", headers=ALICE, query_string={"account_id": a["id"], "memo": "rent"}
    ).get_json()
    assert len(txs["transactions"]) == 1


def test_bad_amounts_are_rejected(banking):
    a = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"}).get_json()
    for amount in ["0", "-5.00", "1.234", "abc", "1e9999"]:
        r = banking.post(
            "/api/v1/transfers",
            headers=ALICE,
            json={"from_account_id": a["id"], "to_account_no": "100000000000", "amount": amount},
        )
        assert r.status_code == 400, amount


def test_errors_do_not_leak_details(banking):
    r = banking.get("/api/v1/nope", headers=ALICE)
    assert r.status_code == 404 and "error" in r.get_json()
    assert banking.get("/health").get_json()["status"] == "ok"
    assert banking.get("/health").headers["X-Content-Type-Options"] == "nosniff"


def test_account_limit_per_user(banking):
    for _ in range(5):
        r = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"})
        assert r.status_code == 201
    r = banking.post("/api/v1/accounts", headers=ALICE, json={"currency": "USD"})
    assert r.status_code == 409 and r.get_json()["error"]["code"] == "ACCOUNT_LIMIT_REACHED"
    assert (
        banking.post("/api/v1/accounts", headers=BOB, json={"currency": "USD"}).status_code == 201
    )
    assert len(banking.get("/api/v1/accounts", headers=ALICE).get_json()["accounts"]) == 5
