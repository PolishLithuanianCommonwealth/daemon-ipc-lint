from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Sequence

from . import __version__
from .analyzer import SEVERITY_RANK, LintFinding, scan_target


def to_sarif(findings: Sequence[LintFinding]) -> Dict[str, object]:
    rules: Dict[str, Dict[str, object]] = {}
    results: List[Dict[str, object]] = []
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

    for f in findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"cwe": f.cwe, "severity": f.severity},
            },
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": levels.get(f.severity, "warning"),
                "message": {"text": f"{f.title} ({f.cwe}). {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line, "snippet": {"text": f.evidence}},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "daemon-ipc-lint", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="daemon-ipc-lint",
        description="Static privilege-boundary linter for C, Go, and Python local daemons and socket services.",
    )
    parser.add_argument("target", help="Source file or directory to audit")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude relative paths matching GLOB")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    try:
        findings = scan_target(target_path, excludes=args.exclude)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"target": str(target_path), "findings": [f.to_dict() for f in findings]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        print(f"Target: {target_path} | Findings: {len(findings)}")
        for f in findings:
            print(f"[{f.severity.upper():8}] {f.rule_id} ({f.cwe}) {f.file}:{f.line}")
            print(f"  Issue: {f.title}")
            print(f"  Code : {f.evidence}")
            print(f"  Fix  : {f.remediation}")

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
