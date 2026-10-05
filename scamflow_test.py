import csv
import json
from unittest.mock import Mock

import pytest

import scamflow
from scamFlow.core import report as core_report


def test_extract_domain_from_display_name_header():
    assert core_report._extract_domain("Lunixor <admin@lunixor.com>") == "lunixor.com"


def test_extract_domain_handles_missing_or_plain_values():
    assert core_report._extract_domain(None) is None
    assert core_report._extract_domain("") is None
    assert core_report._extract_domain("no address here") is None


def test_flatten_nests_keys_and_joins_lists():
    flat = core_report._flatten({"a": {"b": 1}, "links": ["x", "y"]})

    assert flat == {"a.b": 1, "links": "x; y"}


@pytest.fixture
def stub_enrichment(monkeypatch):
    def make_stub(name, result):
        stub = Mock()
        stub.return_value.to_dict.return_value = result
        stub.return_value.enrich_ip.return_value = result
        stub.return_value.abuse_checker.return_value = result
        stub.return_value.lookup_geo.return_value = result
        stub.return_value.check_urls.return_value = result
        stub.return_value.record.return_value = result
        monkeypatch.setattr(core_report, name, stub)
        return stub

    return make_stub


@pytest.fixture
def stubbed_all(stub_enrichment):
    return {
        "DNSLookup": stub_enrichment("DNSLookup", {"dns": True}),
        "IPEnricher": stub_enrichment("IPEnricher", {"ip": True}),
        "AbuseChecker": stub_enrichment("AbuseChecker", {"abuse": True}),
        "GeoLocator": stub_enrichment("GeoLocator", {"geo": True}),
        "WhoisLookup": stub_enrichment("WhoisLookup", {"whois": True}),
        "SafeBrowsingChecker": stub_enrichment("SafeBrowsingChecker", {"sb": True}),
        "CampaignTracker": stub_enrichment("CampaignTracker", {"campaign": True}),
    }


FULL_EMAIL = (
    "From: Scammer <admin@scam.example>\n"
    "Subject: Act now\n"
    "X-Originating-Ip: [8.8.8.8]\n"
    "\n"
    "Visit https://scam.example/login now"
)


def test_build_report_runs_every_enrichment_when_data_present(stubbed_all):
    report = core_report.build_report(FULL_EMAIL)

    for key in ["parsed", "generated_at", "dns", "reverse_dns", "ip_enrichment",
                "abuse_check", "geolocation", "whois", "safe_browsing", "campaign"]:
        assert key in report
    stubbed_all["DNSLookup"].assert_any_call(domain="scam.example")
    stubbed_all["DNSLookup"].assert_any_call(lookup_ip="8.8.8.8")
    stubbed_all["SafeBrowsingChecker"].assert_called_once_with(["https://scam.example/login"])
    stubbed_all["CampaignTracker"].return_value.record.assert_called_once_with("scam.example", "Act now")


def test_build_report_skips_enrichment_without_domain_or_ip(stubbed_all):
    report = core_report.build_report("Subject: no sender info\n")

    assert "parsed" in report
    for key in ["dns", "reverse_dns", "ip_enrichment", "abuse_check", "geolocation",
                "whois", "safe_browsing", "campaign"]:
        assert key not in report
    stubbed_all["SafeBrowsingChecker"].assert_not_called()


def test_write_report_json_round_trip(tmp_path, monkeypatch):
    monkeypatch.setattr(core_report, "JSON_OUTPUT_DIR", str(tmp_path))
    report = {"parsed": {"From": "a@b.example"}, "dns": {"A Records": ["1.2.3.4"]}}

    out_path = core_report.write_report(report, "sample", "json")

    assert out_path.endswith("sample_report.json")
    with open(out_path, "r", encoding="utf-8") as f:
        assert json.load(f) == report


def test_write_report_csv_flattens_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(core_report, "JSON_OUTPUT_DIR", str(tmp_path))

    out_path = core_report.write_report({"parsed": {"From": "a@b.example"}}, "sample", "csv")

    with open(out_path, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.reader(f))
    assert rows == [["field", "value"], ["parsed.From", "a@b.example"]]


def test_write_report_rejects_unknown_format(tmp_path, monkeypatch):
    monkeypatch.setattr(core_report, "JSON_OUTPUT_DIR", str(tmp_path))

    with pytest.raises(ValueError):
        core_report.write_report({}, "sample", "xml")


def test_parse_args_requires_file_or_paste_header():
    with pytest.raises(SystemExit):
        scamflow.parse_args([])


def test_parse_args_accepts_file_with_report_and_csv():
    args = scamflow.parse_args(["--file", "x.eml", "--report", "--output", "csv"])

    assert args.file == "x.eml"
    assert args.report is True
    assert args.output == "csv"


def test_main_reports_missing_file(capsys):
    with pytest.raises(SystemExit) as exc:
        scamflow.main(["--file", "does-not-exist.eml"])

    assert exc.value.code == 1
    assert "file not found" in capsys.readouterr().err
