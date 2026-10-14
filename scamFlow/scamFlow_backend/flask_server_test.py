import json
import os
from io import BytesIO

import pytest

from scamFlow.core.analytics import loader
from scamFlow.scamFlow_backend import flask_server


@pytest.fixture
def client():
    flask_server.app.config["TESTING"] = True
    with flask_server.app.test_client() as test_client:
        yield test_client


@pytest.fixture
def stub_report(monkeypatch):
    saved = {}

    def fake_build_report(raw_email):
        return {"parsed": {"Subject": "stub"}}

    def fake_write_report(report, base_name, output_format):
        saved["base_name"] = base_name
        saved["format"] = output_format
        return os.path.join(flask_server.REPO_ROOT, "scamFlow", "JSON_Output", "stub_report.json")

    monkeypatch.setattr(flask_server, "build_report", fake_build_report)
    monkeypatch.setattr(flask_server, "write_report", fake_write_report)
    return saved


def test_analyze_rejects_empty_json_payload(client):
    response = client.post("/api/analyze", json={"raw_email": "   "})

    assert response.status_code == 400
    assert response.get_json() == {"error": "No email content provided."}


def test_analyze_returns_report_for_pasted_email(client, stub_report):
    response = client.post("/api/analyze", json={"raw_email": "Subject: hi\n"})

    assert response.status_code == 200
    body = response.get_json()
    assert body["parsed"] == {"Subject": "stub"}
    assert body["_saved_to"] == os.path.join("scamFlow", "JSON_Output", "stub_report.json")
    assert stub_report["base_name"].startswith("pasted_")
    assert stub_report["format"] == "json"
    assert body["_id"] == stub_report["base_name"]


def test_analyze_uses_uploaded_file_name(client, stub_report):
    data = {"file": (BytesIO(b"Subject: hi\n"), "suspicious.eml")}
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")

    assert response.status_code == 200
    assert stub_report["base_name"] == "suspicious"
    assert response.get_json()["_id"] == "suspicious"


def test_analyze_sanitizes_hostile_upload_names(client, stub_report):
    data = {"file": (BytesIO(b"Subject: hi\n"), "../../etc/pass wd.eml")}
    client.post("/api/analyze", data=data, content_type="multipart/form-data")

    assert stub_report["base_name"] == "pass_wd"


def test_analyze_falls_back_when_upload_name_is_unusable(client, stub_report):
    data = {"file": (BytesIO(b"Subject: hi\n"), "!!!.eml")}
    client.post("/api/analyze", data=data, content_type="multipart/form-data")

    assert stub_report["base_name"] == "upload"


@pytest.fixture
def seeded_reports(tmp_path, monkeypatch):
    for index, (domain, ip, spf, day) in enumerate(
        [("a.example", "203.0.113.1", "fail", "01"), ("b.example", "203.0.113.1", "pass", "02")]
    ):
        report = {
            "parsed": {
                "From": f"S <x@{domain}>",
                "Subject": f"subject {index}",
                "X-Originating-Ip": ip,
                "SPF": f"{spf} (x)",
                "Links": [],
            },
            "generated_at": f"2026-10-{day}T10:00:00",
            "whois": {"IP WHOIS": {"ASN": "64496"}},
        }
        (tmp_path / f"seed{index}_report.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(loader, "reports_dirs", lambda: [("analysis", str(tmp_path))])


def test_list_analyses_returns_summaries_newest_first(client, seeded_reports):
    response = client.get("/api/analyses")

    assert response.status_code == 200
    assert [item["id"] for item in response.get_json()] == ["seed1", "seed0"]


def test_get_analysis_returns_detail(client, seeded_reports):
    response = client.get("/api/analyses/seed0")

    assert response.status_code == 200
    body = response.get_json()
    assert body["sender_domain"] == "a.example"
    assert body["auth"]["spf"] == "fail"
    assert body["parsed"]["Subject"] == "subject 0"


def test_get_analysis_keeps_the_pipelines_key_order(client, seeded_reports):
    body = client.get("/api/analyses/seed0").get_json()

    assert list(body["parsed"]) == ["From", "Subject", "X-Originating-Ip", "SPF", "Links"]


def test_get_analysis_unknown_id_is_404(client, seeded_reports):
    response = client.get("/api/analyses/nope")

    assert response.status_code == 404
    assert response.get_json() == {"error": "Analysis not found."}


def test_get_analysis_rejects_traversal_style_ids(client, seeded_reports):
    assert client.get("/api/analyses/..%2F..%2Fsecret").status_code == 404
    assert client.get("/api/analyses/%2e%2e").status_code == 404


def test_charts_endpoint_aggregates(client, seeded_reports):
    body = client.get("/api/charts").get_json()

    assert body["emails_per_domain"]["labels"] == ["a.example", "b.example"]
    assert body["timeline"]["values"] == [1, 1]


def test_graph_endpoint_joins_shared_ip(client, seeded_reports):
    body = client.get("/api/graph").get_json()
    nodes = {node["id"]: node for node in body["nodes"]}

    assert nodes["ip:203.0.113.1"]["count"] == 2
