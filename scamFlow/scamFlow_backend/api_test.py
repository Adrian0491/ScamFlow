import json
import os
from io import BytesIO

import pytest
from fastapi.testclient import TestClient

from scamFlow.core.analytics import loader
from scamFlow.scamFlow_backend import api


@pytest.fixture
def client():
    return TestClient(api.app)


@pytest.fixture
def stub_report(monkeypatch):
    saved = {}

    def fake_build_report(raw_email):
        saved["raw_email"] = raw_email
        return {"parsed": {"Subject": "stub"}}

    def fake_write_report(report, base_name, output_format):
        saved["base_name"] = base_name
        saved["format"] = output_format
        return os.path.join(api.REPO_ROOT, "scamFlow", "JSON_Output", "stub_report.json")

    monkeypatch.setattr(api, "build_report", fake_build_report)
    monkeypatch.setattr(api, "write_report", fake_write_report)
    return saved


def upload(client, filename, content=b"Subject: hi\n"):
    return client.post("/api/analyze", files={"file": (filename, BytesIO(content))})


def test_analyze_rejects_empty_json_payload(client):
    response = client.post("/api/analyze", json={"raw_email": "   "})

    assert response.status_code == 400
    assert response.json() == {"error": "No email content provided."}


@pytest.mark.parametrize("payload", [{}, {"raw_email": 5}, [], "text"])
def test_analyze_rejects_unusable_json_shapes(client, payload):
    response = client.post("/api/analyze", json=payload)

    assert response.status_code == 400
    assert response.json() == {"error": "No email content provided."}


def test_analyze_rejects_malformed_json(client):
    response = client.post("/api/analyze", content=b"{nope", headers={"content-type": "application/json"})

    assert response.status_code == 400
    assert response.json() == {"error": "No email content provided."}


def test_analyze_rejects_multipart_without_a_file(client):
    response = client.post("/api/analyze", data={"note": "x"}, files={"other": ("x.txt", BytesIO(b"x"))})

    assert response.status_code == 400
    assert response.json() == {"error": "No email content provided."}


def test_analyze_returns_report_for_pasted_email(client, stub_report):
    response = client.post("/api/analyze", json={"raw_email": "Subject: hi\n"})

    assert response.status_code == 200
    body = response.json()
    assert body["parsed"] == {"Subject": "stub"}
    assert body["_saved_to"] == os.path.join("scamFlow", "JSON_Output", "stub_report.json")
    assert stub_report["raw_email"] == "Subject: hi\n"
    assert stub_report["base_name"].startswith("pasted_")
    assert stub_report["format"] == "json"
    assert body["_id"] == stub_report["base_name"]


def test_analyze_uses_uploaded_file_name_and_content(client, stub_report):
    response = upload(client, "suspicious.eml", b"Subject: from file\n")

    assert response.status_code == 200
    assert stub_report["base_name"] == "suspicious"
    assert stub_report["raw_email"] == "Subject: from file\n"
    assert response.json()["_id"] == "suspicious"


def test_analyze_sanitizes_hostile_upload_names(client, stub_report):
    upload(client, "../../etc/pass wd.eml")

    assert stub_report["base_name"] == "pass_wd"


def test_analyze_sanitizes_windows_style_paths(client, stub_report):
    upload(client, "C:\\Users\\me\\evil name.eml")

    assert stub_report["base_name"] == "evil_name"


def test_analyze_falls_back_when_upload_name_is_unusable(client, stub_report):
    upload(client, "!!!.eml")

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
    assert [item["id"] for item in response.json()] == ["seed1", "seed0"]


def test_list_analyses_matches_the_frontend_contract(client, seeded_reports):
    item = client.get("/api/analyses").json()[0]

    assert list(item) == [
        "id", "analyzed_at", "sender", "sender_domain", "subject", "ip", "spf", "source", "synthetic",
    ]
    assert item["source"] == "analysis"
    assert item["synthetic"] is False


def test_get_analysis_returns_detail(client, seeded_reports):
    response = client.get("/api/analyses/seed0")

    assert response.status_code == 200
    body = response.json()
    assert body["sender_domain"] == "a.example"
    assert body["auth"]["spf"] == "fail"
    assert body["parsed"]["Subject"] == "subject 0"


def test_get_analysis_keeps_the_pipelines_key_order(client, seeded_reports):
    body = client.get("/api/analyses/seed0").json()

    assert list(body["parsed"]) == ["From", "Subject", "X-Originating-Ip", "SPF", "Links"]


def test_get_analysis_omits_sections_that_were_not_collected(client, seeded_reports):
    body = client.get("/api/analyses/seed0").json()

    assert "parsed" in body and "whois" in body
    assert "dns" not in body
    assert "campaign" not in body


def test_get_analysis_unknown_id_is_404(client, seeded_reports):
    response = client.get("/api/analyses/nope")

    assert response.status_code == 404
    assert response.json() == {"error": "Analysis not found."}


def test_get_analysis_rejects_traversal_style_ids(client, seeded_reports):
    assert client.get("/api/analyses/..%2F..%2Fsecret").status_code == 404
    assert client.get("/api/analyses/%2e%2e").status_code == 404


def test_charts_endpoint_aggregates(client, seeded_reports):
    body = client.get("/api/charts").json()

    assert body["emails_per_domain"]["labels"] == ["a.example", "b.example"]
    assert body["timeline"]["values"] == [1, 1]
    assert {"name": "fail", "value": 1} in body["spf_results"]


def test_graph_endpoint_joins_shared_ip(client, seeded_reports):
    body = client.get("/api/graph").json()
    nodes = {node["id"]: node for node in body["nodes"]}

    assert nodes["ip:203.0.113.1"]["count"] == 2


def test_empty_store_serves_empty_but_valid_responses(client, tmp_path, monkeypatch):
    monkeypatch.setattr(loader, "reports_dirs", lambda: [("analysis", str(tmp_path))])

    assert client.get("/api/analyses").json() == []
    assert client.get("/api/graph").json() == {"nodes": [], "edges": []}
    assert client.get("/api/charts").json()["emails_per_domain"] == {"labels": [], "values": []}


def test_unknown_routes_and_methods_use_the_error_body_shape(client):
    missing = client.get("/api/nope")
    wrong_method = client.get("/api/analyze")

    assert missing.status_code == 404
    assert missing.json() == {"error": "Not Found"}
    assert wrong_method.status_code == 405
    assert wrong_method.json() == {"error": "Method Not Allowed"}


def test_openapi_documents_every_endpoint(client):
    paths = client.get("/openapi.json").json()["paths"]

    assert set(paths) == {
        "/api/analyze", "/api/analyses", "/api/analyses/{report_id}", "/api/charts", "/api/graph",
    }
