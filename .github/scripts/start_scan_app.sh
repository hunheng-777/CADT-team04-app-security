#!/usr/bin/env bash
# Start a throw-away scan copy of the Flask app and make a short-lived token for ZAP.
# Works with the app at ./app/app.py (team layout) or ./app.py (repo root).
# CI-only settings: Team 5 and Team 1 are not reachable from a CI runner, so this copy uses
# mock crypto and HS256. These settings are never used in a real deployment.
set -euo pipefail

ROOT="$(pwd)"
if [ -f app/app.py ]; then
  APP_DIR=app
elif [ -f app.py ]; then
  APP_DIR=.
else
  echo "::error::app.py not found (looked in ./app and ./)"
  exit 1
fi

OUT="${SCAN_OUT:-$ROOT/scan-data}"
mkdir -p "$OUT"
export USE_MOCK_CRYPTO=true AUTH_MODE=hs256
export DATABASE_PATH="$OUT/scan.db" AUDIT_LOG_PATH="$OUT/audit.jsonl"
export INTERNAL_SERVICE_TOKEN=ci-scan-internal-token
export TEAM5_CRYPTO_TOKEN=ci-scan-not-a-real-token
export TEAM10_PROXY_URL=http://127.0.0.1:9

# fresh random secret on every run: there is no secret to store, and none to leak
JWT_SECRET="$(openssl rand -hex 32)"
export JWT_SECRET
echo "::add-mask::$JWT_SECRET"

cd "$APP_DIR"
python -c "import db; db.init_db(); db.seed()"
USER_ID="$(python -c "import os,sqlite3; print(sqlite3.connect(os.environ['DATABASE_PATH']).execute('select id from users limit 1').fetchone()[0])")"
TOKEN="$(python -c "import jwt,os,sys,time; print(jwt.encode({'sub': sys.argv[1], 'exp': int(time.time())+3600}, os.environ['JWT_SECRET'], algorithm='HS256'))" "$USER_ID")"
echo "::add-mask::$TOKEN"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "ZAP_TOKEN=$TOKEN" >> "$GITHUB_ENV"
fi

nohup python app.py > "$OUT/app.log" 2>&1 &
for _ in $(seq 1 30); do
  curl -sf http://127.0.0.1:5000/healthz > /dev/null && break
  sleep 1
done
curl -sf http://127.0.0.1:5000/healthz
echo
echo "scan instance is up (app dir: $APP_DIR)"
