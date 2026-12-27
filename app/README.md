# app/

Member 2 places the Flask application files here (`app.py`, `requirements.txt`, etc.).

Rules enforced by CI/CD:
- All dependencies listed in `app/requirements.txt`
- PEP 8 formatting (`flake8`, max line length 100)
- Parameterized SQL queries only (enforced by Semgrep SAST)
- Never commit `.env` or real secrets

---

# CADT Team 4: Banking API, Citizen API, Portal

Python 3.11+, Flask, SQLite, Pydantic.
**`.env` is not in Git** (it holds the T5 token). After cloning, copy `.env.example` to `.env` and fill it in; ask the team lead for the secrets privately.
Never commit `.env`, `.pem` or `.key` files, and never paste tokens or passwords into the repo.

## Run (Windows PowerShell or Linux)
Run every command below from inside the `app/` folder (`cd app`). The project root for `.env`, `certs/`, `data/` and `logs/` is `app/`.

```text
python -m venv .venv
.venv\Scripts\activate            # Linux: source .venv/bin/activate
pip install -r requirements.txt
python scripts/seed_dev.py        # demo applications APP-1001 / APP-2001 (only needed for T10's delete test)
python scripts/get_token.py --key dev_citizen_01.pem   # 15-minute T1 token (asks for the password)
python scripts/run_all.py         # LIVE mode: real T1/T5/T10 (Tailscale must be running)
python scripts/run_all.py --mock  # OFFLINE mode: fake T5/T10, prints a test token
python -m pytest -q               # 61 tests, mock mode
```
Portal: http://<BIND_HOST>:8080, for example http://100.118.168.26:8080 (sign in by pasting a T1 access token). Optional TLS 1.3: `python scripts/make_portal_cert.py`, then restart.
Other teams must reach our APIs over Tailscale: set `BIND_HOST=<your tailscale ip>` in `.env`.

## Layout and owners
| Path | Owner | What |
|---|---|---|
| `banking_api/`, `citizen_api/`, `common/` | M2 | APIs, DB, validation, JWT, T5 client, JSON logs |
| `portal/` | M1 | UI, session, forwarding to APIs and T10 |
| `.github/workflows/security.yml`, `Dockerfile`, `docker-compose.yml` | M3 | tests, Semgrep, SBOM + Cosign, ZAP |
| `tests/`, ZAP job | M4 | SQLi, JWT attack, BOLA, encryption tests |
| `docs/openapi.yaml`, SBOM job | M5 | API contract for other teams, SBOM |

## Decisions (write these in the interface agreements)
- Normal endpoints accept only `token_use=access`; admin endpoints accept only `token_use=jit` (+ `elevated_role=db_operator`, `ticket`, `approved_by`). Wrong type = 403. Bad/expired/revoked = 401. T1 unreachable = reject (fail closed).
- T5 down = HTTP 503, never plaintext. `record_id` = row UUID (`accounts.id`, `citizens.id`); AAD tables/columns: `accounts.balance`, `citizens.national_id`.
- Owner checks use `sub`. Other people's records give 403.
- No `/api/v1/ai-assist`: the portal server calls T10 directly with the user's token.

## Team 7 log export (mutual TLS 1.3)
Our security events (blocked attacks, auth failures, sensitive operations, 5xx) are sent to T7 as `t7.fwlog.v1` events.
Code: `common/t7.py`. Everything is also kept in the local log (`logs/t4-app.log`), which is the backup.
1. **Key + CSR** (Git Bash, project folder). The `.key` never leaves your machine and never goes in Git:
   ```text
   MSYS_NO_PATHCONV=1 openssl ecparam -name prime256v1 -genkey -noout -out certs/t4-log-exporter.key
   MSYS_NO_PATHCONV=1 openssl req -new -key certs/t4-log-exporter.key -subj "/O=Team 4/CN=t4-log-exporter" -out certs/t4-log-exporter.csr
   sha256sum certs/t4-log-exporter.csr
   ```
   Send T7 the `.csr` and the SHA-256 only.
2. **T7's CA**: save their `t7-ca.crt` as `certs/t7-ca.crt`, run `openssl x509 -in certs/t7-ca.crt -noout -fingerprint -sha256`
   and confirm with T7 (voice/chat) that it matches `4E:A1:65:CC:...:8D:87:E5`.
3. **Signed client certificate**: T7 signs the CSR. Save it as `certs/t4-log-exporter.crt`.
4. In `.env` set `T7_ENABLE=1`. Run on the machine with Tailscale IP 100.118.168.26, then restart `run_all.py`.
5. **Test event**: `python scripts/send_t7_test_event.py` (add `--dry-run` to only print it). Give T7 the printed `event_id`.
If the TLS name check fails, `T7_SERVER_NAME` must match a name in T7's server certificate (default `t7-logging.tail838181.ts.net`).

## Verified against the real services (live mode, by the team)
- **T1:** real sign-in (2-step MFA), JWKS signature check, revoked token gives 401, missing or tampered token gives 401, JIT request, approval and elevation worked, a normal citizen gets 403 on the admin endpoint.
- **T5:** balances and National IDs are stored as ciphertext (`enc:v1:...`); decrypt returns the right values; the National ID is shown masked (`*****6789`); blind index works.
- **Banking:** accounts created, a 10.00 transfer left 90.00 and 10.00, overspending and negative amounts are rejected.
- **Attacks:** SQL injection text returns no data and no error; invalid input gets 400.
- **T7:** the exporter connected with mutual TLS 1.3 and T7 holds the 32 events we sent (including resent ones).
- **T10:** the three portal tests (attack blocked, normal answer, delete request needing approval) were run.
- **Automated tests:** 61 pass (`python -m pytest -q`, mock mode).

## Known limits and still open
1. **Login is "paste a token".** The real in-browser T1 login (a user's Ed25519 key) is not built. `scripts/get_token.py` does the 2 steps from the command line.
2. **The CI pipeline was never run.** Semgrep, ZAP, Syft/Cosign and Docker are not verified; `.github/workflows/security.yml` is a first draft and the ZAP job is set to `fail_action: false` until it is tuned.
3. **No rate limiting,** so T7 gets no rate-limit events.
4. **Firewall (T6):** our ports are 8080 (portal), 5002 (Citizen API), 5001 (Banking API). Zones are proposals until T6 confirms.
5. **Not in this repo:** GitHub branch protection and signed commits (repository settings), the compliance mapping and the dossier (M5).
6. **T10 after approval:** if T10 deletes records through our Citizen API, the delete rule for their token still has to be agreed.
