import json

import pytest

from scamFlow.core.analytics import charts, graph, loader


def make_report(domain, ip, spf="pass", when="2026-10-01T10:00:00", links=None, asn="64496", subject="hi", **extra):
    report = {
        "parsed": {
            "From": f"Sender <a@{domain}>",
            "Subject": subject,
            "X-Originating-Ip": ip,
            "SPF": f"{spf} (details)",
            "Authentication-Results": f"mx.test; spf={spf}; dkim=pass; dmarc=fail",
            "Links": links or [],
        },
        "generated_at": when,
        "dns": {"A Records": [ip]},
        "whois": {"IP WHOIS": {"ASN": asn}},
    }
    report.update(extra)
    return report


@pytest.fixture
def reports_dir(tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    analyses = tmp_path / "analyses"
    fixtures.mkdir()
    analyses.mkdir()
    monkeypatch.setattr(loader, "reports_dirs", lambda: [("analysis", str(analyses)), ("fixture", str(fixtures))])
    return analyses, fixtures


def write(directory, report_id, report):
    (directory / f"{report_id}_report.json").write_text(json.dumps(report), encoding="utf-8")


def test_auth_checks_reads_spf_from_header_and_dkim_dmarc_from_results():
    parsed = {"SPF": "softfail (x)", "Authentication-Results": "mx; dkim=pass; dmarc=fail header.from=a.test"}

    assert loader.auth_checks(parsed) == {"spf": "softfail", "dkim": "pass", "dmarc": "fail"}


def test_auth_checks_marks_missing_values_unknown():
    assert loader.auth_checks({}) == {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}


def test_auth_checks_falls_back_to_authentication_results_for_spf():
    parsed = {"Authentication-Results": "mx; spf=fail smtp.mailfrom=a.test"}

    assert loader.auth_checks(parsed)["spf"] == "fail"


def test_auth_checks_rejects_unrecognised_keywords():
    assert loader.auth_checks({"SPF": "banana (x)"})["spf"] == "unknown"


def test_summarize_extracts_core_fields():
    summary = loader.summarize(make_report("scam.example", "203.0.113.1", spf="fail"), "r1", "analysis")

    assert summary["id"] == "r1"
    assert summary["sender_domain"] == "scam.example"
    assert summary["ip"] == "203.0.113.1"
    assert summary["spf"] == "fail"
    assert summary["synthetic"] is False


def test_summarize_flags_synthetic_reports():
    summary = loader.summarize(make_report("a.example", "203.0.113.1", _synthetic=True), "r1", "fixture")

    assert summary["synthetic"] is True
    assert summary["source"] == "fixture"


def test_list_summaries_sorted_newest_first(reports_dir):
    analyses, fixtures = reports_dir
    write(analyses, "old", make_report("a.example", "203.0.113.1", when="2026-10-01T10:00:00"))
    write(fixtures, "new", make_report("b.example", "203.0.113.2", when="2026-10-05T10:00:00"))

    assert [s["id"] for s in loader.list_summaries()] == ["new", "old"]


def test_earlier_directory_wins_on_id_clash(reports_dir):
    analyses, fixtures = reports_dir
    write(analyses, "same", make_report("real.example", "203.0.113.1"))
    write(fixtures, "same", make_report("fake.example", "203.0.113.2"))

    summaries = loader.list_summaries()

    assert len(summaries) == 1
    assert summaries[0]["sender_domain"] == "real.example"


def test_unreadable_and_non_object_files_are_skipped(reports_dir):
    analyses, _ = reports_dir
    (analyses / "broken_report.json").write_text("{nope", encoding="utf-8")
    (analyses / "list_report.json").write_text("[1, 2]", encoding="utf-8")
    write(analyses, "good", make_report("a.example", "203.0.113.1"))

    assert [s["id"] for s in loader.list_summaries()] == ["good"]


def test_get_detail_returns_sections_and_auth(reports_dir):
    analyses, _ = reports_dir
    write(analyses, "one", make_report("a.example", "203.0.113.1", campaign={"count": 3}))

    found = loader.get_detail("one")

    assert found["auth"]["dkim"] == "pass"
    assert found["campaign"] == {"count": 3}
    assert found["parsed"]["Subject"] == "hi"


@pytest.mark.parametrize("bad_id", ["../secret", "a/b", "a\\b", "", "x y"])
def test_get_detail_rejects_unsafe_ids(reports_dir, bad_id):
    assert loader.get_detail(bad_id) is None


def test_get_detail_unknown_id(reports_dir):
    assert loader.get_detail("missing") is None


def test_fixtures_are_opt_in(monkeypatch):
    monkeypatch.delenv("SCAMFLOW_INCLUDE_FIXTURES", raising=False)
    assert [source for source, _ in loader.reports_dirs()] == ["analysis"]

    monkeypatch.setenv("SCAMFLOW_INCLUDE_FIXTURES", "1")
    assert [source for source, _ in loader.reports_dirs()] == ["analysis", "fixture"]


def test_committed_fixtures_load_and_are_marked_synthetic(monkeypatch, tmp_path):
    monkeypatch.setattr(loader, "reports_dirs", lambda: [("fixture", loader.FIXTURES_DIR)])

    summaries = loader.list_summaries()

    assert len(summaries) >= 9
    assert all(s["synthetic"] for s in summaries)
    assert len({s["id"] for s in summaries}) == len(summaries)
    assert {"pass", "fail", "softfail", "neutral", "none"} <= {s["spf"] for s in summaries}


def test_overview_counts_domains_spf_and_days():
    summaries = [
        loader.summarize(make_report("a.example", "203.0.113.1", spf="fail", when="2026-10-01T10:00:00"), "1", "analysis"),
        loader.summarize(make_report("a.example", "203.0.113.1", spf="fail", when="2026-10-01T18:00:00"), "2", "analysis"),
        loader.summarize(make_report("b.example", "203.0.113.2", spf="pass", when="2026-10-04T10:00:00"), "3", "analysis"),
    ]

    overview = charts.overview(summaries)

    assert overview["emails_per_domain"] == {"labels": ["a.example", "b.example"], "values": [2, 1]}
    assert {"name": "fail", "value": 2} in overview["spf_results"]
    assert overview["timeline"]["labels"] == ["2026-10-01", "2026-10-02", "2026-10-03", "2026-10-04"]
    assert overview["timeline"]["values"] == [2, 0, 0, 1]


def test_overview_of_nothing_is_empty():
    assert charts.overview([]) == {
        "emails_per_domain": {"labels": [], "values": []},
        "spf_results": [],
        "timeline": {"labels": [], "values": []},
    }


def test_overview_ignores_unparseable_timestamps():
    summaries = [loader.summarize(make_report("a.example", "203.0.113.1", when="not a date"), "1", "analysis")]

    assert charts.overview(summaries)["timeline"] == {"labels": [], "values": []}


def test_graph_joins_shared_infrastructure():
    reports = [
        make_report("one.example", "203.0.113.1", links=["https://short.example/a"]),
        make_report("two.example", "203.0.113.1", links=["https://short.example/b"]),
    ]

    result = graph.build_graph(reports)
    nodes = {n["id"]: n for n in result["nodes"]}

    assert nodes["ip:203.0.113.1"]["count"] == 2
    assert nodes["asn:AS64496"]["count"] == 2
    assert nodes["link:short.example"]["count"] == 2
    assert nodes["domain:one.example"]["count"] == 1
    edges = {(e["source"], e["target"]): e for e in result["edges"]}
    assert edges[("ip:203.0.113.1", "asn:AS64496")]["weight"] == 2
    assert edges[("domain:one.example", "ip:203.0.113.1")]["relations"] == ["resolves to", "sent from"]


def test_graph_skips_self_links_and_error_records():
    report = make_report("one.example", "203.0.113.1", links=["https://one.example/login"])
    report["dns"] = {"A Records": ["Error: The DNS query name does not exist"]}

    result = graph.build_graph([report])

    assert not any(n["kind"] == "link" for n in result["nodes"])
    assert not any(n["label"].startswith("Error") for n in result["nodes"])


def test_graph_falls_back_to_ip_enrichment_asn_name():
    report = make_report("one.example", "203.0.113.1")
    report["whois"] = {}
    report["ip_enrichment"] = {"AS Name": "EXAMPLE-AS"}

    assert "asn:EXAMPLE-AS" in {n["id"] for n in graph.build_graph([report])["nodes"]}


def test_graph_of_nothing_is_empty():
    assert graph.build_graph([]) == {"nodes": [], "edges": []}


def test_graph_from_committed_fixtures_has_overlapping_infrastructure(monkeypatch):
    monkeypatch.setattr(loader, "reports_dirs", lambda: [("fixture", loader.FIXTURES_DIR)])

    result = graph.build_graph([report for _, _, report in loader.load_reports()])
    ip_counts = [n["count"] for n in result["nodes"] if n["kind"] == "ip"]

    assert max(ip_counts) > 1
