\# ZAP findings: Team 4 Banking and Citizen API



Date: 26 Dec 2026

Code version scanned: branch feat/team4-apps-v2, commit d2b81eb

Tool: ZAP 2.17.1, active scan, OpenAPI import (app/docs/openapi.yaml)

Setup: local mock stack (python scripts/run\_all.py --mock), citizen\_01 test token

Targets: Banking API (127.0.0.1:5001), Citizen API (127.0.0.1:5002)

Evidence: zap-before.html (token removed)



\## Results: before and after M2's fixes



| | Before (26 Dec, commit d2b81eb) | After (27 Dec, M2's fixes merged) |

|---|---|---|

| High | 0 | 0 |

| Medium | 0 | 0 |

| Low | 1 | 0 |

| Informational | 1 | 1 |

| Evidence | zap-before.html | zap-after.html |



| # | Finding | Risk | Where | Status | Action |

|---|---|---|---|---|---|

| 1 | Server leaks version information (Server header) | Low | 10 endpoints on 5001 and 5002 | Fixed | M2 changed the server name at the source; all three services now send only "Server: api". Confirmed by header check and rescan |

| 2 | User Agent Fuzzer | Informational | accounts, transfers | No action | No difference in behaviour between browsers |

| 3 | No limit on accounts per user (about 50 created by the scan) | Low (observation) | POST /api/v1/accounts | Fixed | Limit of 5 accounts per user; the 6th returns 409 ACCOUNT\_LIMIT\_REACHED (14 such refusals seen in the rescan) |

| 4 | Listing accounts calls T5 decrypt once per account | Low (observation) | GET /api/v1/accounts | Mitigated | Bounded by the 5-account limit; batching not confirmed |



\## Rescan details (27 Dec)

Both APIs scanned separately with fresh tokens on a fresh database with demo data. No 401 (token valid throughout) and no 500 in either scan.

Banking API: 200: 46, 201: 7, 400: 1656, 403: 615, 404: 2195, 405: 10, 409: 14.

Citizen API: 200: 55, 201: 47, 400: 1093, 403: 218, 404: 3107, 405: 15, 308: 2.

\## Reply codes seen by the app during the scan

No 401 replies, so the token stayed valid for the whole scan.

404: 5212, 400: 2749, 403: 828, 200: 123, 201: 64, 405: 4, 308: 2.

No 5xx server errors in about 9,000 requests.



\## Manual tests (26 Dec 2026, mock stack)

| Test | Result |

|---|---|

| SQL injection on accounts/lookup (account\_no) | 400 INVALID\_INPUT, rejected by input validation. Pass |

| SQL injection on transactions memo (' OR 1=1 --) | 0 results, while a normal search for "rent payment" returned the stored transfer. Pass |

| Negative transfer amount (-100) | 400 INVALID\_INPUT. Pass |

| Citizen token on admin/ledger-adjust | 403 FORBIDDEN. Pass |

| Staff JIT token on admin/ledger-adjust | Accepted, balance adjusted on a mock account. Pass |

| Token with a changed signature | 401 INVALID\_TOKEN, original token returned 200. Pass |

| Token with alg=none (no signature) | 401 INVALID\_TOKEN, original token returned 200. Pass |

| HS256 token signed with the public key (algorithm confusion) | 401 INVALID\_TOKEN. Pass |

| Read another citizen's application (citizen\_01 asks for APP-1001, owned by citizen\_02) | 403 FORBIDDEN. Own application APP-2001 returned 200. Pass |



\## CI pipeline

ZAP API scan job rewritten for the 3-service app (branch feat/zap-ci-v2). It starts the mock stack, scans the Banking and Citizen APIs with a test token, removes the token from the reports, and fails the build on any High alert or if the scan did not reach the app.

First run on GitHub (DevSecOps Pipeline run #27, manual trigger on feat/zap-ci-v2): all jobs passed, including DAST. The gate reported 4102 requests reaching the app, 31 answered 2xx, and no High alerts (2 Informational alert types). The saved reports contain no token.

\## Limits

\- ZAP used placeholder IDs, so deep business logic was only lightly covered.

\- Mock Team 1, Team 5 and Team 10 services were used, not the real ones.

\- Not yet tested by hand: the citizens/me endpoint (profile update).

\- On the first scan, ESET blocked part of ZAP's traffic on the laptop. For the rescan, ESET network attack protection was paused so all requests reached the app.

