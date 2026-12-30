import csv
import json
import os
import re
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from scamFlow.modules.email.campaign_tracker import CampaignTracker
from scamFlow.modules.email.log_parser import LogParser
from scamFlow.core.lookups.dns_lookup import DNSLookup
from scamFlow.core.lookups.ip_enrichment import AbuseChecker, GeoLocator, IPEnricher, WhoisLookup
from scamFlow.core.lookups.safe_browsing import SafeBrowsingChecker
from scamFlow.logging.log_indexing import Logging

JSON_OUTPUT_DIR = "scamFlow/JSON_Output"
log = Logging()


# ---------- Small helpers: no state, so plain functions ----------

def _extract_domain(email_field: Optional[str]) -> Optional[str]:
    """Pull the sending domain out of a header value like 'Name <user@domain.com>'."""
    if not email_field:
        return None
    match = re.search(r"@([\w.-]+\.[A-Za-z]{2,})", email_field)
    return match.group(1) if match else None


def _text(value: object) -> str:
    """Return the value as a stripped string, or "" if it isn't a string."""
    return value.strip() if isinstance(value, str) else ""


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


# ---------- Email reports: used by the CLI and the API ----------

def build_report(raw_email: str) -> Dict:
    """Parse the raw email, then enrich its domain/IP via DNS, WHOIS, abuse and geo lookups."""
    parsed = LogParser(raw_email).extract_all()
    report: Dict = {"parsed": parsed, "generated_at": datetime.now().isoformat()}

    domain = _extract_domain(_text(parsed.get("From"))) or ""
    ip = _text(parsed.get("X-Originating-Ip"))
    subject = _text(parsed.get("Subject"))
    links = parsed.get("Links")
    links = links if isinstance(links, list) else []
    log.info(f"Email analysis: domain={domain or '-'}, ip={ip or '-'}, links={len(links)}")

    if domain:
        log.info(f"Performing DNS lookup for domain: {domain}")
        report["dns"] = DNSLookup(domain=domain).to_dict()

    if ip:
        log.info(f"Performing IP lookups for: {ip}")
        report["reverse_dns"] = DNSLookup(lookup_ip=ip).to_dict()
        report["ip_enrichment"] = IPEnricher(ip).enrich_ip()
        report["abuse_check"] = AbuseChecker(ip).abuse_checker()
        report["geolocation"] = GeoLocator(ip).lookup_geo()

    if domain or ip:
        log.info(f"Performing WHOIS lookup for domain: {domain or '-'} and IP: {ip or '-'}")
        report["whois"] = WhoisLookup(domain=domain, ip=ip).to_dict()

    if links:
        log.info(f"Performing Safe Browsing check for {len(links)} links")
        report["safe_browsing"] = SafeBrowsingChecker(links).check_urls()

    if domain:
        log.info(f"Recording campaign for domain: {domain}")
        report["campaign"] = CampaignTracker().record(domain, subject)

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
        log.error(f"Unsupported output format: {output_format}")
        raise ValueError(f"Unsupported output format: {output_format}")
    log.info(f"Report saved to {out_path}")
    return out_path


# ---------- Domain checks: a class, because it holds state ----------

class DomainReporter:
    """Checks a single domain or link, running the lookups at the same time.

    Create one and reuse it: it owns its thread pool, and later its cache and safe list.
    """

    def __init__(self, timeout: float = 8, max_workers: int = 16):
        self.timeout = timeout
        self.pool = ThreadPoolExecutor(max_workers=max_workers)
        self.log = log

    def _wait_hook(self, future: Future) -> Any:
        """Wait for a lookup to finish, or give up after self.timeout seconds."""
        try:
            return future.result(timeout=self.timeout)
        except TimeoutError:
            self.log.warning(f"Lookup timed out after {self.timeout}s")
            return {"Error": "Lookup timed out"}
        except Exception as e:
            self.log.error(f"Lookup failed: {e}")
            return {"Error": str(e)}

    def check(self, address: str) -> Dict:
        """Check a single domain or link, running the lookups at the same time."""
        address = address.strip()
        url = address if "://" in address else f"http://{address}"
        domain = urlparse(url).hostname
        if not domain:
            self.log.error(f"Not a valid domain or link: {address!r}")
            raise ValueError(f"Not a valid domain or link: {address!r}")

        self.log.info(f"Domain check started: {domain}")

        # Round 1: only needs the domain
        dns_job = self.pool.submit(DNSLookup(domain=domain).to_dict)
        whois_job = self.pool.submit(WhoisLookup(domain=domain).domain_whois)
        safe_job = self.pool.submit(SafeBrowsingChecker([url]).check_urls)

        # Round 2: needs the IP, so it waits for DNS
        dns = self._wait_hook(dns_job)
        ip = next((r for r in dns.get("A Records", []) if not r.startswith("Error")), "")
        ip_jobs = {}
        if ip:
            ip_jobs = {
                "ip_whois": self.pool.submit(WhoisLookup(ip=ip).ip_whois),
                "abuse_check": self.pool.submit(AbuseChecker(ip).abuse_checker),
                "geolocation": self.pool.submit(GeoLocator(ip).lookup_geo),
            }
        else:
            self.log.warning(f"No IP found for {domain}, skipping IP lookups")

        report: Dict = {
            "domain": domain,
            "generated_at": datetime.now().isoformat(),
            "dns": dns,
            "domain_whois": self._wait_hook(whois_job),
            "safe_browsing": self._wait_hook(safe_job),
        }
        report.update({name: self._wait_hook(job) for name, job in ip_jobs.items()})
        self.log.info(f"Domain check finished: {domain}")
        return report


if __name__ == "__main__":
    # Usage, from the repo root: python -m scamFlow.core.report dhl.com
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m scamFlow.core.report <domain_or_link>")
        sys.exit(1)

    domain_or_link = sys.argv[1]
    result = DomainReporter().check(domain_or_link)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", domain_or_link)
    print(f"Report saved to {write_report(result, safe_name, 'json')}")