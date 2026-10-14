import json
import os
import re
from typing import Dict, List, Optional, Tuple

from scamFlow.core import report as core_report
from scamFlow.core.report import _extract_domain

REPORT_SUFFIX = "_report.json"
ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
FIXTURES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "test_fixtures",
    "reports",
)
SECTION_KEYS = [
    "parsed", "dns", "reverse_dns", "ip_enrichment", "abuse_check",
    "geolocation", "whois", "safe_browsing", "campaign",
]
AUTH_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}


def reports_dirs() -> List[Tuple[str, str]]:
    """Directories to read saved reports from, as (source, path). Fixtures are opt-in."""
    dirs = [("analysis", core_report.JSON_OUTPUT_DIR)]
    if os.getenv("SCAMFLOW_INCLUDE_FIXTURES") == "1":
        dirs.append(("fixture", FIXTURES_DIR))
    return dirs


def _result_keyword(value: Optional[str]) -> str:
    first = value.split()[0].lower().rstrip(";") if value and value.strip() else ""
    return first if first in AUTH_RESULTS else "unknown"


def auth_checks(parsed: Dict) -> Dict[str, str]:
    """Pull SPF/DKIM/DMARC result keywords out of the headers, or 'unknown' when absent."""
    results = parsed.get("Authentication-Results") or ""

    def from_results(name: str) -> str:
        match = re.search(rf"\b{name}=(\w+)", results, re.IGNORECASE)
        return _result_keyword(match.group(1)) if match else "unknown"

    spf = _result_keyword(parsed.get("SPF"))
    return {
        "spf": spf if spf != "unknown" else from_results("spf"),
        "dkim": from_results("dkim"),
        "dmarc": from_results("dmarc"),
    }


def summarize(report: Dict, report_id: str, source: str) -> Dict:
    parsed = report.get("parsed") or {}
    return {
        "id": report_id,
        "analyzed_at": report.get("generated_at"),
        "sender": parsed.get("From"),
        "sender_domain": _extract_domain(parsed.get("From")),
        "subject": parsed.get("Subject"),
        "ip": parsed.get("X-Originating-Ip"),
        "spf": auth_checks(parsed)["spf"],
        "source": source,
        "synthetic": bool(report.get("_synthetic")),
    }


def detail(report: Dict, report_id: str, source: str) -> Dict:
    result = summarize(report, report_id, source)
    result["auth"] = auth_checks(report.get("parsed") or {})
    for key in SECTION_KEYS:
        if key in report:
            result[key] = report[key]
    return result


def _read(path: str) -> Optional[Dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def load_reports() -> List[Tuple[str, str, Dict]]:
    """All readable saved reports as (id, source, report). Earlier directories win on id clashes."""
    seen = set()
    loaded = []
    for source, directory in reports_dirs():
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if not name.endswith(REPORT_SUFFIX):
                continue
            report_id = name[: -len(REPORT_SUFFIX)]
            if report_id in seen or not ID_PATTERN.match(report_id):
                continue
            data = _read(os.path.join(directory, name))
            if data is not None:
                seen.add(report_id)
                loaded.append((report_id, source, data))
    return loaded


def list_summaries() -> List[Dict]:
    summaries = [summarize(report, rid, source) for rid, source, report in load_reports()]
    return sorted(summaries, key=lambda s: s["analyzed_at"] or "", reverse=True)


def get_detail(report_id: str) -> Optional[Dict]:
    if not ID_PATTERN.match(report_id):
        return None
    for source, directory in reports_dirs():
        data = _read(os.path.join(directory, f"{report_id}{REPORT_SUFFIX}"))
        if data is not None:
            return detail(data, report_id, source)
    return None
