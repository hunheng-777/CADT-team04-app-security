"""zap_gate.py - fail the pipeline when OWASP ZAP reports a High alert.

Usage: python .github/scripts/zap_gate.py zap-out/zap.json scan-data/audit.jsonl

Also fails when the scan clearly did not reach the app (too few requests in the audit
log), so a broken scan can never look like a clean one.
"""
import json
import os
import sys

MIN_REQUESTS = 20
RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}


def main(report_path, audit_path):
    with open(audit_path, encoding="utf-8") as fh:
        seen = sum(1 for _ in fh)
    if seen < MIN_REQUESTS:
        print(f"::error::ZAP sent only {seen} requests to the app (need >= {MIN_REQUESTS})")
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
    print(f"ZAP: {len(alerts)} alert type(s), {seen} requests reached the app\n{table}")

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
        sys.exit("usage: zap_gate.py <zap.json> <audit.jsonl>")
    sys.exit(main(sys.argv[1], sys.argv[2]))
