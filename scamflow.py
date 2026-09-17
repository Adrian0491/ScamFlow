#!/usr/bin/env python3
"""ScamFlow CLI: parse a suspicious email and optionally enrich + report on it."""
import argparse
import csv
import json
import os
import re
import sys
from datetime import datetime
from typing import Dict, Optional

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(REPO_ROOT)
sys.path.insert(0, REPO_ROOT)

from scamFlow.scamFlow_parser.log_parser import LogParser
from scamFlow.scamFlow_parser.campaign_tracker import CampaignTracker
from scamFlow.scamFlow_networking.dns_lookup import DNSLookup
from scamFlow.scamFlow_networking.ip_enrichment import IPEnricher, AbuseChecker, GeoLocator, WhoisLookup
from scamFlow.scamFlow_networking.safe_browsing import SafeBrowsingChecker

JSON_OUTPUT_DIR = "scamFlow/JSON_Output"


def _extract_domain(email_field: Optional[str]) -> Optional[str]:
    """Pull the sending domain out of a header value like 'Name <user@domain.com>'."""
    if not email_field:
        return None
    match = re.search(r"@([\w.-]+\.[A-Za-z]{2,})", email_field)
    return match.group(1) if match else None


def _flatten(data: Dict, prefix: str = "") -> Dict[str, str]:
    flat: Dict[str, str] = {}
    for key, value in data.items():
        full_key = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            flat.update(_flatten(value, full_key))
        elif isinstance(value, list):
            flat[full_key] = "; ".join(str(v) for v in value)
        else:
            flat[full_key] = value
    return flat


def build_report(raw_email: str) -> Dict:
    """Parse the raw email, then enrich its domain/IP via DNS, WHOIS, abuse and geo lookups."""
    parsed = LogParser(raw_email).extract_all()
    report: Dict = {"parsed": parsed, "generated_at": datetime.now().isoformat()}

    domain = _extract_domain(parsed.get("From"))
    if domain:
        report["dns"] = DNSLookup(domain=domain).to_dict()

    ip = parsed.get("X-Originating-Ip")
    if ip:
        report["reverse_dns"] = DNSLookup(lookup_ip=ip).to_dict()
        report["ip_enrichment"] = IPEnricher(ip).enrich_ip()
        report["abuse_check"] = AbuseChecker(ip).abuse_checker()
        report["geolocation"] = GeoLocator(ip).lookup_geo()

    if domain or ip:
        report["whois"] = WhoisLookup(domain=domain, ip=ip).to_dict()

    links = parsed.get("Links") or []
    if links:
        report["safe_browsing"] = SafeBrowsingChecker(links).check_urls()

    if domain:
        report["campaign"] = CampaignTracker().record(domain, parsed.get("Subject"))

    return report


def write_report(report: Dict, base_name: str, output_format: str) -> str:
    os.makedirs(JSON_OUTPUT_DIR, exist_ok=True)
    if output_format == "json":
        out_path = os.path.join(JSON_OUTPUT_DIR, f"{base_name}_report.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=False, default=str)
    elif output_format == "csv":
        out_path = os.path.join(JSON_OUTPUT_DIR, f"{base_name}_report.csv")
        with open(out_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["field", "value"])
            for key, value in _flatten(report).items():
                writer.writerow([key, value])
    else:
        raise ValueError(f"Unsupported output format: {output_format}")
    return out_path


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
