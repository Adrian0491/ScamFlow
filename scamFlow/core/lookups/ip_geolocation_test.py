import json

from scamFlow.core.lookups import http_client
from scamFlow.core.lookups.ip_geolocation import geolocate_ip

GEOPY_GEOCODE = "scamFlow.core.lookups.ip_geolocation.geolocator.geocode"
HTTP_GET = "scamFlow.core.lookups.http_client.get"


def fake_ip_api(monkeypatch, status, payload=None):
    """Answer ip-api.com calls with a canned response and record how it was called."""
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return http_client.Response(status, json.dumps(payload or {}).encode("utf-8"))

    monkeypatch.setattr(HTTP_GET, fake_get)
    return calls


def test_geolocate_ip_success_geopy(mock_geopy_success, monkeypatch):
    calls = fake_ip_api(monkeypatch, 200, {
        "status": "success",
        "country": "United States",
        "regionName": "California",
        "city": "Mountain View",
        "isp": "Google LLC",
        "org": "Google",
        "lat": 37.4056,
        "lon": -122.0775,
        "timezone": "America/Los_Angeles",
    })

    result = geolocate_ip("8.8.8.8")

    assert result["ip"] == "8.8.8.8"
    assert result["geopy_latitude"] == 38.8977
    assert result["geopy_longitude"] == -77.0365
    assert result["geopy_address"] == "1600 Pennsylvania Ave NW, Washington, DC"
    assert result["geopy_country"] == "United States"
    assert result["api_city"] == "Mountain View"
    assert result["api_isp"] == "Google LLC"
    assert "timestamp" in result
    assert calls == [("http://ip-api.com/json/8.8.8.8", {"timeout": 5})]


def test_geolocate_ip_fallback_when_geopy_has_no_data(monkeypatch):
    monkeypatch.setattr(GEOPY_GEOCODE, lambda ip: None)
    fake_ip_api(monkeypatch, 200, {
        "status": "success",
        "country": "Australia",
        "city": "Sydney",
        "isp": "Cloudflare",
        "org": "APNIC",
        "lat": -33.869,
        "lon": 151.206,
        "timezone": "Australia/Sydney",
    })

    result = geolocate_ip("1.1.1.1")

    assert result["geopy_status"] == "No data found"
    assert result["api_country"] == "Australia"
    assert result["api_city"] == "Sydney"


def test_geolocate_api_failure_keeps_geopy_result(mock_geopy_success, monkeypatch):
    fake_ip_api(monkeypatch, 429)

    result = geolocate_ip("8.8.8.8")

    assert result["ipapi_error"] == "HTTP error 429"
    assert result["geopy_country"] == "United States"


def test_geolocate_reports_ip_api_failure_status(mock_geopy_success, monkeypatch):
    fake_ip_api(monkeypatch, 200, {"status": "fail", "message": "reserved range"})

    assert geolocate_ip("8.8.8.8")["ipapi_status"] == "reserved range"


def test_geolocate_reports_network_errors(mock_geopy_success, monkeypatch):
    def boom(url, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr(HTTP_GET, boom)

    assert geolocate_ip("8.8.8.8")["ipapi_error"] == "Request failed due to timed out"
