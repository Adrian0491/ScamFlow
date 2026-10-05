import os

import pytest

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


def test_home_page_renders(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"ScamFlow" in response.data
    assert b"/static/style.css" in response.data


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


def test_analyze_uses_uploaded_file_name(client, stub_report):
    from io import BytesIO

    data = {"file": (BytesIO(b"Subject: hi\n"), "suspicious.eml")}
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")

    assert response.status_code == 200
    assert stub_report["base_name"] == "suspicious"
