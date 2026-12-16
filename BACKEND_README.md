# T4 Banking and Citizen API (Member 2 backend)

Flask + SQLite + Pydantic. Parameterized SQL only, Team 5 encryption for
national_id and balance, JWT auth (Team 1 RS256 or HS256 for offline tests).

## Run
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    copy .env.example .env      # then fill in the real values
    python -c "import db; db.init_db(); db.seed()"
    python app.py               # http://127.0.0.1:5000

## Test (no Team 5 or Team 1 needed)
    pytest -q                   # uses mock crypto + temp DB

## Offline scan instance (for ZAP / Semgrep demos)
    $env:USE_MOCK_CRYPTO="true"
    $env:AUTH_MODE="hs256"
    $env:DATABASE_PATH="data/scan.db"
    python -c "import db; db.init_db(); db.seed()"   # prints user_id / account_id
    python app.py

Token for authenticated scans (replace USER_UUID with a seeded user_id):
    python -c "import jwt,os,time; from dotenv import load_dotenv; load_dotenv(); print(jwt.encode({'sub':'USER_UUID','exp':int(time.time())+1800}, os.environ['JWT_SECRET'], algorithm='HS256'))"
Send as header:  Authorization: Bearer <token>   (valid 30 min)

## Endpoints
| Method | Path | Auth |
|---|---|---|
| GET  | /healthz | none |
| GET  | /api/v1/accounts/<user_uuid> | Bearer JWT (sub must equal user_uuid) |
| POST | /api/v1/transfers | Bearer JWT |
| GET  | /api/v1/transactions?q= | Bearer JWT |
| POST | /api/v1/ai-assist | Bearer JWT (forwards to Team 10) |
| POST | /api/v1/internal/transfers | X-Internal-Service-Token (Team 10 callback) |

Transfer body: {"from_account_id":"<uuid4>","to_account_id":"<uuid4>","amount_cents":10000,"reference":"text"}
All money is integer cents. Every validation failure returns 400 {"error":"INVALID_REQUEST"}.

## Files
app.py (endpoints), schemas.py (Pydantic), db.py + schema.sql (SQLite),
crypto_client.py (Team 5), auth.py (JWT), audit_logger.py (JSON logs),
test_security.py + test_security_rs256.py (tests)

## Security checks (latest run)
pytest: 53 passed. pip-audit: no known vulnerabilities. bandit: no issues.

## Known limits
No rate limiting, Flask dev server, plain HTTP on localhost/Tailscale,
HS256 stand-in until Team 1 is verified with a real token.
