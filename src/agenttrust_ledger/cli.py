from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import Limits, Policy
from .rules import (
    RULE_CATALOG,
    analyze_inventory,
    diff_reports,
    load_external_suppressions,
    render_markdown,
    render_sarif,
    render_terminal,
    verify_report,
)
from .walker import walk_target


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agenttrust-ledger", description="Offline AI extension auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Inspect a skill, MCP config, or extension directory")
    scan.add_argument("target", type=Path)
    scan.add_argument("--format", choices=("terminal", "json", "sarif", "md"), default="terminal")
    scan.add_argument("--output", type=Path)
    scan.add_argument("--ignore-file", type=Path, help="External suppression file (never loaded from target)")
    scan.add_argument("--max-file-bytes", type=int, default=1_048_576)
    scan.add_argument("--max-total-bytes", type=int, default=25_000_000)
    scan.add_argument("--max-files", type=int, default=2_000)
    scan.add_argument("--max-depth", type=int, default=16)
    scan.add_argument("--timeout-seconds", type=float, default=30.0)
    scan.add_argument("--block-on-incomplete", action="store_true")

    diff = sub.add_parser("diff", help="Compare two JSON reports for capability or license drift")
    diff.add_argument("previous", type=Path)
    diff.add_argument("current", type=Path)
    diff.add_argument("--fail-on-regression", action="store_true")

    ver = sub.add_parser("verify", help="Verify JSON report schema and SHA-256 digest")
    ver.add_argument("report", type=Path)

    sub.add_parser("rules", help="List deterministic built-in rules")
    return parser


def _write_out(text: str, output: Path | None) -> None:
    if output is not None:
        with output.open("x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text + ("" if text.endswith("\n") else "\n"))


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "rules":
        _write_out(json.dumps(RULE_CATALOG, indent=2, ensure_ascii=True), None)
        return 0

    if args.command == "verify":
        try:
            if args.report.stat().st_size > 16000000:
                return 2
            data = json.loads(args.report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"error: failed to load report: {type(exc).__name__}\n")
            return 2
        try:
            res = verify_report(data)
        except (ValueError, TypeError, KeyError, AttributeError):
            return 2
        _write_out(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True), None)
        return 0 if res["integrity_verified"] and res["schema_verified"] else 1

    if args.command == "diff":
        try:
            if any(p.stat().st_size > 16000000 for p in (args.previous,args.current)):
                return 2
            prev_rep = json.loads(args.previous.read_text(encoding="utf-8"))
            curr_rep = json.loads(args.current.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"error: failed to read report files: {type(exc).__name__}\n")
            return 2
        try:
            delta = diff_reports(prev_rep, curr_rep)
        except (ValueError, TypeError, KeyError, AttributeError):
            return 2
        _write_out(json.dumps(delta, indent=2, sort_keys=True, ensure_ascii=True), None)
        return 1 if (args.fail_on_regression and delta["regression_detected"]) else 0

    if args.command == "scan":
        import math
        if not (1 <= args.max_file_bytes <= 1048576 and 1 <= args.max_total_bytes <= 25000000 and 1 <= args.max_files <= 2000 and 0 <= args.max_depth <= 16 and math.isfinite(args.timeout_seconds) and 0 < args.timeout_seconds <= 30):
            return 2
        root = args.target.resolve()
        if args.output and (args.output.resolve() == root or args.output.resolve().is_relative_to(root) or args.output.exists()):
            return 2
        if args.ignore_file and (args.ignore_file.resolve() == root or args.ignore_file.resolve().is_relative_to(root) or args.ignore_file.stat().st_size > 65536):
            return 2
        suppressions: set[str] = set()
        if args.ignore_file is not None:
            try:
                suppressions = load_external_suppressions(args.ignore_file)
            except OSError:
                sys.stderr.write("error: unable to read external ignore file\n")
                return 2
        limits = Limits(
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_files=args.max_files,
            max_depth=args.max_depth,
            timeout_seconds=args.timeout_seconds,
        )
        policy = Policy(block_on_incomplete=args.block_on_incomplete)
        try:
            inv = walk_target(args.target, limits)
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2
        report = analyze_inventory(inv, limits, policy, external_suppressions=suppressions)

        if args.format == "json":
            rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)
        elif args.format == "sarif":
            rendered = render_sarif(report)
        elif args.format == "md":
            rendered = render_markdown(report)
        else:
            rendered = render_terminal(report)
        try:
            _write_out(rendered, args.output)
        except OSError:
            return 2

        disp = report["summary"]["disposition"]
        if disp == "BLOCKED_BY_POLICY":
            return 1
        if disp == "INCOMPLETE_SCAN":
            return 3
        if disp == "REVIEW_REQUIRED":
            return 4
        return 0

    return 2

