#!/usr/bin/env python3
"""Security gate.

Reads the Semgrep, Grype and ZAP JSON reports produced by the pipeline,
counts findings per severity and FAILS (exit 1) if any count is above the
limit defined in thresholds.yml. Writes a summary table to the GitHub job
summary and an optional JSON result (useful for metrics over time).

Usage: python security/gate.py --config security/thresholds.yml --reports reports [--out gate-result.json]
"""
import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

import yaml

ZAP_RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}


def find_report(reports_dir: str, name: str) -> Path:
    hits = sorted(Path(reports_dir).rglob(name))
    if not hits:
        sys.exit(f"::error::Report '{name}' not found under '{reports_dir}' - did a scan job fail?")
    return hits[0]


def semgrep_counts(path: Path) -> Counter:
    """Semgrep severities: ERROR / WARNING / INFO."""
    data = json.loads(path.read_text())
    return Counter(r["extra"]["severity"] for r in data.get("results", []))


def grype_counts(path: Path, only_fixed: bool) -> Counter:
    """Grype severities: Critical / High / Medium / Low / Negligible / Unknown.
    Matches ignored through .grype.yaml are already moved to 'ignoredMatches'."""
    data = json.loads(path.read_text())
    counts = Counter()
    for match in data.get("matches", []):
        vuln = match["vulnerability"]
        if only_fixed and vuln.get("fix", {}).get("state") != "fixed":
            continue  # no patch available: cannot be fixed by upgrading
        counts[vuln["severity"]] += 1
    return counts


def zap_counts(path: Path, ignored_plugins: set) -> Counter:
    """ZAP: counts distinct alert types (not every URL instance) per risk level."""
    data = json.loads(path.read_text())
    counts = Counter()
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            if int(alert.get("pluginid", -1)) in ignored_plugins:
                continue  # triaged false positive
            counts[ZAP_RISK.get(str(alert.get("riskcode")), "Unknown")] += 1
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default="security/thresholds.yml")
    parser.add_argument("--reports", default="reports")
    parser.add_argument("--out", help="write the result as JSON to this file")
    args = parser.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text())
    counts = {
        "semgrep": semgrep_counts(find_report(args.reports, "semgrep.json")),
        "grype": grype_counts(find_report(args.reports, "grype.json"),
                              cfg.get("grype", {}).get("only_fixed", True)),
        "zap": zap_counts(find_report(args.reports, "zap.json"),
                          set(cfg.get("zap", {}).get("ignore_plugins", []))),
    }

    rows, failed = [], False
    for tool, limits in cfg.items():
        for level, limit in limits.items():
            # skip options such as only_fixed (bool) or ignore_plugins (list)
            if isinstance(limit, bool) or not isinstance(limit, int):
                continue
            found = counts[tool].get(level, 0)
            passed = found <= limit
            failed |= not passed
            rows.append({"tool": tool, "severity": level, "found": found,
                         "limit": limit, "passed": passed})

    table = ["| Tool | Severity | Findings | Limit | Result |", "|---|---|---|---|---|"]
    table += [f"| {r['tool']} | {r['severity']} | {r['found']} | {r['limit']} | "
              f"{'✅ pass' if r['passed'] else '❌ FAIL'} |" for r in rows]
    verdict = "❌ **Security gate FAILED**" if failed else "✅ **Security gate passed**"
    markdown = "## Security gate\n\n" + "\n".join(table) + f"\n\n{verdict}\n"
    print(markdown)

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(markdown)

    if args.out:
        Path(args.out).write_text(json.dumps({
            "passed": not failed,
            "rows": rows,
            "all_counts": {tool: dict(c) for tool, c in counts.items()},
            "commit": os.environ.get("GITHUB_SHA"),
        }, indent=2))

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
