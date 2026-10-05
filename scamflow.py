#!/usr/bin/env python3
"""ScamFlow CLI: parse a suspicious email and optionally enrich + report on it."""
import argparse
import json
import os
import sys
from datetime import datetime

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(REPO_ROOT)
sys.path.insert(0, REPO_ROOT)

from scamFlow.core.report import build_report, write_report  # noqa: E402
from scamFlow.modules.email.log_parser import LogParser  # noqa: E402


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scamflow.py",
        description="Parse a suspicious email, optionally enrich its domain/IP and write a report.",
    )
    parser.add_argument("--file", help="Path to a .eml/.log file containing the raw email.")
    parser.add_argument(
        "--paste-header",
        action="store_true",
        help="Read raw email text from stdin instead of a file "
             "(end input with Ctrl+D on Linux/macOS or Ctrl+Z then Enter on Windows).",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Run DNS/IP enrichment and write a report to disk, instead of just parsing headers.",
    )
    parser.add_argument(
        "--output",
        choices=["json", "csv"],
        default="json",
        help="Report output format, used with --report. Default: json.",
    )
    args = parser.parse_args(argv)
    if not args.file and not args.paste_header:
        parser.error("one of --file or --paste-header is required")
    return args


def main(argv=None) -> None:
    args = parse_args(argv)

    if args.file:
        if not os.path.isfile(args.file):
            print(f"[ERROR] file not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            raw_email = f.read()
        base_name = os.path.splitext(os.path.basename(args.file))[0]
    else:
        print("Paste the raw email/header text, then press Ctrl+D (Linux/macOS) or Ctrl+Z+Enter (Windows):")
        raw_email = sys.stdin.read()
        base_name = f"pasted_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    if not raw_email.strip():
        print("[ERROR] no email content provided", file=sys.stderr)
        sys.exit(1)

    if args.report:
        report = build_report(raw_email)
        print(json.dumps(report, indent=4, ensure_ascii=False, default=str))
        out_path = write_report(report, base_name, args.output)
        print(f"\n[INFO] Report written to {out_path}")
    else:
        parsed = LogParser(raw_email).extract_all()
        print(json.dumps(parsed, indent=4, ensure_ascii=False))


if __name__ == "__main__":
    main()
