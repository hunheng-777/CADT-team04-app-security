#!/usr/bin/env bash
# Start the mock stack (Banking API 5001, Citizen API 5002, Portal 8080, fake T5/T10) for ZAP.
# CI-only: no real Team 1, 5 or 10 is reachable from a CI runner. The token is a throw-away
# test token signed by a key that exists only inside this run.
set -euo pipefail

ROOT="$(pwd)"
OUT="${SCAN_OUT:-$ROOT/scan-data}"
mkdir -p "$OUT"
export ZAP_TOKEN_FILE="$OUT/token.txt"
export ZAP_TOKEN_TTL=3600
export PYTHONUNBUFFERED=1

cd app
nohup python -u scripts/ci_stack.py > "$OUT/app.log" 2>&1 &

for _ in $(seq 1 60); do
  if [ -s "$ZAP_TOKEN_FILE" ] \
     && curl -sf http://127.0.0.1:5001/health > /dev/null \
     && curl -sf http://127.0.0.1:5002/health > /dev/null; then
    break
  fi
  sleep 1
done

curl -sf http://127.0.0.1:5001/health && echo
curl -sf http://127.0.0.1:5002/health && echo

TOKEN="$(tr -d '\n\r' < "$ZAP_TOKEN_FILE")"
echo "::add-mask::$TOKEN"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "ZAP_TOKEN=$TOKEN" >> "$GITHUB_ENV"
fi
echo "scan stack is up (log: $OUT/app.log)"s