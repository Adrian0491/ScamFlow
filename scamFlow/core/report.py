import csv
import json
import os
import re
from datetime import datetime
from typing import Dict, Optional

from scamFlow.modules.email.campaign_tracker import CampaignTracker
from scamFlow.modules.email.log_parser import LogParser
from scamFlow.core.lookups.dns_lookup import DNSLookup
from scamFlow.core.lookups.ip_enrichment import AbuseChecker, GeoLocator, IPEnricher, WhoisLookup
from scamFlow.core.lookups.safe_browsing import SafeBrowsingChecker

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
