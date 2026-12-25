"""JWT attack tests (T1 contract).
Expected: bad token -> 401, valid token but not allowed -> 403."""

import pytest

from tests.helpers import (
    alg_none,
    attacker_key,
    bearer,
    hs256_confusion,
    jit_token,
    make_token,
    tampered,
)

URL = "/api/v1/accounts"


def test_valid_token_is_accepted(banking):
    assert banking.get(URL, headers=bearer(make_token())).status_code == 200


def test_missing_token(banking):
    assert banking.get(URL).status_code == 401


@pytest.mark.parametrize(
    "name,token",
    [
        ("expired", lambda: make_token(exp_in=-10)),
        ("tampered signature", lambda: tampered(make_token())),
        ("wrong audience", lambda: make_token(aud="t10-guardrail-proxy")),
        ("wrong issuer", lambda: make_token(iss="https://evil.example")),
        ("signed by attacker key", lambda: make_token(signer=attacker_key)),
        ("alg none", lambda: alg_none(make_token())),
        ("HS256 key confusion", lambda: hs256_confusion(make_token())),
        ("garbage", lambda: "not.a.jwt"),
    ],
)
def test_bad_tokens_get_401(banking, name, token):
    assert banking.get(URL, headers=bearer(token())).status_code == 401, name


def test_jit_token_cannot_use_normal_endpoint(banking):
    assert banking.get(URL, headers=bearer(jit_token())).status_code == 403


def test_access_token_cannot_use_admin_endpoint(banking):
    r = banking.post(
        "/api/v1/admin/ledger-adjust",
        headers=bearer(make_token()),
        json={
            "account_id": "00000000-0000-0000-0000-000000000000",
            "new_balance": "1.00",
            "reason": "test reason",
        },
    )
    assert r.status_code == 403


@pytest.mark.parametrize(
    "overrides",
    [
        {"ticket": ""},
        {"approved_by": ""},
        {"elevated_role": "ai_override"},
    ],
)
def test_incomplete_jit_claims_get_403(banking, overrides):
    r = banking.post(
        "/api/v1/admin/ledger-adjust",
        headers=bearer(jit_token(**overrides)),
        json={
            "account_id": "00000000-0000-0000-0000-000000000000",
            "new_balance": "1.00",
            "reason": "test reason",
        },
    )
    assert r.status_code == 403
