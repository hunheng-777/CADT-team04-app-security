"""zap_gate.py - fail the pipeline when OWASP ZAP reports a High alert.

Usage: python .github/scripts/zap_gate.py zap-out/zap.json scan-data/app.log

Also fails when the scan clearly did not reach the app, so a broken scan (no token, wrong
port) can never look like a clean one. It reads the app's log, which has one JSON line per
request ("event": "http_request").
"""
import json
import os
import sys

MIN_REQUESTS = 200  # a real scan of both APIs sends thousands
MIN_SUCCESS = 10  # requests answered 2xx: proves the token was accepted
RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}


def count_requests(log_path):
    total = ok = 0
    with open(log_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("event") != "http_request":
                continue
            total += 1
            if str(entry.get("result", "")).startswith("2"):
                ok += 1
    return total, ok


def main(report_path, log_path):
    seen, ok = count_requests(log_path)
    if seen < MIN_REQUESTS:
        print(f"::error::ZAP sent only {seen} requests to the app (need >= {MIN_REQUESTS})")
        return 1
    if ok < MIN_SUCCESS:
        print(
            f"::error::Only {ok} requests were answered 2xx (need >= {MIN_SUCCESS}); "
            "the scan was probably not authenticated"
        )
        return 1

    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
    alerts = [a for site in report.get("site", []) for a in site.get("alerts", [])]

    rows = sorted(alerts, key=lambda a: -int(a.get("riskcode", 0)))
    lines = ["| Risk | Alert | Instances |", "|---|---|---|"]
    for a in rows:
        risk = RISK.get(str(a.get("riskcode")), "?")
        lines.append(f"| {risk} | {a.get('alert', '?')} | {a.get('count', '?')} |")
    table = "\n".join(lines)
    print(
        f"ZAP: {len(alerts)} alert type(s); {seen} requests reached the app, {ok} answered 2xx\n"
        f"{table}"
    )

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### OWASP ZAP result\n\n" + table + "\n")

    high = [a for a in alerts if str(a.get("riskcode")) == "3"]
    if high:
        print(f"::error::{len(high)} High risk alert(s) found - build failed")
        return 1
    print("No High risk alerts.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: zap_gate.py <zap.json> <app.log>")
    sys.exit(main(sys.argv[1], sys.argv[2]))
