# Member 4: OWASP ZAP findings (SA-11 developer testing, PCI DSS 6, ASVS V14)

Target: Team 4 API, scan instance (mock crypto, HS256), spec `openapi.json`. Reports: `zap-before.html`, `zap-after.html`.

| # | Alert | Risk | Endpoint | Decision | Reason / fix | Owner | Status |
|---|---|---|---|---|---|---|---|
| 1 | | | | fix / accept | | M2 | open |

Rules: every High is fixed. A Medium or Low may be accepted only with a written reason.

## Manual tests
| Test | Request | Expected | Result |
|---|---|---|---|
| SQL injection in search | `GET /api/v1/transactions?q=' OR 1=1 --` | 200 `[]`, never 500 | |
| SQL injection in path | `GET /api/v1/accounts/1' OR '1'='1` | 400 | |
| No token | `GET /api/v1/transactions` | 401 | |
| Other user's account | `GET /api/v1/accounts/<other uuid>` | 403 | |
| Negative amount | `POST /api/v1/transfers` amount -1 | 400 | |

## Before / after
| | High | Medium | Low | Info |
|---|---|---|---|---|
| Before fixes | | | | |
| After fixes | | | | |
