"""Command-line interface.

Exit codes: 0 = gate passed, 1 = findings at/above --fail-on, 2 = usage/IO error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .models import ScanResult, Severity
from .report import render_json, render_text
from .rules import load_custom_rules
from .scanner import Scanner, apply_baseline, load_baseline, write_baseline


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="llm-security-scanner",
        description="Scan prompts, documents, and LLM inputs/outputs for "
                    "AI-specific security risks (OWASP LLM Top 10).")
    p.add_argument("paths", nargs="*", help="files or directories to scan")
    p.add_argument("--stdin", action="store_true", help="read text from stdin")
    p.add_argument("--context", choices=["auto", "prompt", "document", "output"],
                   default="auto",
                   help="what the text is; document/output escalate injection rules")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on", default="high",
                   choices=[s.name.lower() for s in Severity] + ["none"],
                   help="exit 1 when a finding is at/above this severity (default: high)")
    p.add_argument("--baseline", help="baseline/allowlist JSON file of accepted findings")
    p.add_argument("--write-baseline", metavar="PATH",
                   help="write current findings as a baseline file and exit 0")
    p.add_argument("--rules", help="custom rules file (.json, .yaml, .yml)")
    p.add_argument("--output", "-o", help="write the report to this file")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.paths and not args.stdin:
        print("error: give at least one path or --stdin", file=sys.stderr)
        return 2
    try:
        extra = load_custom_rules(args.rules) if args.rules else None
        scanner = Scanner(extra_rules=extra)
        result = ScanResult()
        if args.paths:
            result = scanner.scan_paths(args.paths, context=args.context)
        if args.stdin:
            text = sys.stdin.read()
            result.files_scanned += 1
            result.bytes_scanned += len(text.encode("utf-8"))
            result.findings.extend(
                scanner.scan_text(text, source="<stdin>", context=args.context))
            result.findings.sort(
                key=lambda f: (-f.severity.value, f.source, f.line, f.rule_id))
        if args.write_baseline:
            write_baseline(result.findings, args.write_baseline)
            print(f"Wrote baseline with {len(result.findings)} finding(s) "
                  f"to {args.write_baseline}")
            return 0
        if args.baseline:
            result.findings = apply_baseline(
                result.findings, load_baseline(args.baseline))
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    fail_on = None if args.fail_on == "none" else Severity.parse(args.fail_on)
    report = (render_json(result) if args.format == "json"
              else render_text(result, fail_on=fail_on))
    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)
    if fail_on is not None and result.max_severity is not None \
            and result.max_severity.value >= fail_on.value:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
