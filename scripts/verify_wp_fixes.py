#!/usr/bin/env python3
"""
wp-security-architect: Before/After Verification Delta Reporter (stdlib only).

Re-runs live read-only checks from audit_wp_security.py and compares every check
against a baseline JSON report generated earlier.

Usage:
  python verify_wp_fixes.py https://example.com --before audit-report.json
  python verify_wp_fixes.py https://example.com --before audit-report.json --md verification-report.md
"""

import argparse
import datetime
import json
import os
import sys
from typing import Dict, List

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import audit_wp_security as auditor  # noqa: E402


def compare_reports(before_checks: List[Dict], after_checks: List[Dict]) -> List[Dict]:
    before_map = {c["id"]: c for c in before_checks}
    after_map = {c["id"]: c for c in after_checks}
    all_ids = list(dict.fromkeys(list(before_map.keys()) + list(after_map.keys())))

    rank = {"FAIL": 0, "WARN": 1, "INFO": 2, "PASS": 3}
    deltas = []
    for cid in all_ids:
        b = before_map.get(cid)
        a = after_map.get(cid)
        b_status = b["status"] if b else "N/A"
        a_status = a["status"] if a else "N/A"
        title = (a or b)["title"]
        priority = (a or b)["priority"]

        if b_status == a_status:
            change = "UNCHANGED"
        elif b_status == "N/A":
            change = "NEW"
        elif a_status == "N/A":
            change = "REMOVED"
        elif rank.get(a_status, 0) > rank.get(b_status, 0):
            change = "IMPROVED"
        else:
            change = "REGRESSED"

        deltas.append({
            "id": cid,
            "priority": priority,
            "title": title,
            "before": b_status,
            "after": a_status,
            "change": change,
            "detail": (a or b)["detail"],
        })
    return deltas


def render_markdown(target: str, before_ts: str, after_ts: str, deltas: List[Dict]) -> str:
    counts = {"IMPROVED": 0, "REGRESSED": 0, "UNCHANGED": 0, "NEW": 0, "REMOVED": 0}
    for d in deltas:
        counts[d["change"]] = counts.get(d["change"], 0) + 1

    lines = [
        f"# WordPress Security Verification — `{target}`",
        "",
        f"- **Baseline (UTC):** `{before_ts}`",
        f"- **Verified (UTC):** `{after_ts}`",
        f"- **Delta:** `IMPROVED={counts['IMPROVED']}` | `REGRESSED={counts['REGRESSED']}` | `UNCHANGED={counts['UNCHANGED']}` | `NEW={counts['NEW']}` | `REMOVED={counts['REMOVED']}`",
        "",
        "| Priority | Check | Before | After | Delta | Detail |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for d in deltas:
        det = d["detail"].replace("|", "\\|")
        lines.append(f"| `{d['priority']}` | {d['title']} | `{d['before']}` | **{d['after']}** | `{d['change']}` | {det} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify WordPress security fixes against a baseline JSON report.")
    parser.add_argument("url", help="Target WordPress site URL (e.g. https://example.com)")
    parser.add_argument("--before", required=True, help="Path to baseline JSON report from audit_wp_security.py")
    parser.add_argument("--wp-auth", action="store_true", help="Include authenticated WP REST checks if env vars are set")
    parser.add_argument("--md", dest="md_out", help="Write Markdown delta report to this path")
    parser.add_argument("--timeout", type=int, default=auditor.DEFAULT_TIMEOUT, help="HTTP timeout in seconds")
    args = parser.parse_args()

    with open(args.before, "r", encoding="utf-8") as f:
        before_report = json.load(f)

    base_url, apex_domain = auditor.normalize_base_url(args.url)
    if args.wp_auth and base_url.startswith("http://"):
        print("refusing to send application passwords over plain HTTP; use https://", file=sys.stderr)
        return 3
    after_checks, _ = auditor.audit_external(base_url, apex_domain, args.timeout)
    if args.wp_auth:
        after_checks.extend(auditor.audit_wp_auth(base_url, args.timeout))

    after_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    deltas = compare_reports(before_report.get("checks", []), after_checks)
    md_text = render_markdown(base_url, before_report.get("timestamp", "unknown"), after_ts, deltas)

    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md_text)

    improved = sum(1 for d in deltas if d["change"] == "IMPROVED")
    regressed = sum(1 for d in deltas if d["change"] == "REGRESSED")
    removed = sum(1 for d in deltas if d["change"] == "REMOVED")
    print(f"Verification complete for {base_url}: IMPROVED={improved} REGRESSED={regressed} REMOVED={removed} TOTAL={len(deltas)}")
    for d in deltas:
        if d["change"] in ("IMPROVED", "REGRESSED", "REMOVED"):
            print(f"  [{d['change']}] {d['title']}: {d['before']} -> {d['after']}")

    if any(d["change"] == "REGRESSED" and d["priority"] == "P1" for d in deltas):
        return 2
    if any(d["change"] == "REGRESSED" for d in deltas):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        print(f"internal error: {exc}", file=sys.stderr)
        sys.exit(4)
