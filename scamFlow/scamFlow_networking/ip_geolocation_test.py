import responses

from scamFlow.scamFlow_networking.ip_geolocation import geolocate_ip

GEOPY_GEOCODE = "scamFlow.scamFlow_networking.ip_geolocation.geolocator.geocode"


@responses.activate
def test_geolocate_ip_success_geopy(mock_geopy_success):
    responses.add(
        responses.GET,
        "http://ip-api.com/json/8.8.8.8",
        json={
            "status": "success",
            "country": "United States",
            "regionName": "California",
            "city": "Mountain View",
            "isp": "Google LLC",
            "org": "Google",
            "lat": 37.4056,
            "lon": -122.0775,
            "timezone": "America/Los_Angeles",
        },
        status=200,
    )

    result = geolocate_ip("8.8.8.8")

    assert result["ip"] == "8.8.8.8"
    assert result["geopy_latitude"] == 38.8977
    assert result["geopy_longitude"] == -77.0365
    assert result["geopy_address"] == "1600 Pennsylvania Ave NW, Washington, DC"
    assert result["geopy_country"] == "United States"
    assert result["api_city"] == "Mountain View"
    assert result["api_isp"] == "Google LLC"
    assert "timestamp" in result


@responses.activate
def test_geolocate_ip_fallback_when_geopy_has_no_data(monkeypatch):
    monkeypatch.setattr(GEOPY_GEOCODE, lambda ip: None)
    responses.add(
        responses.GET,
        "http://ip-api.com/json/1.1.1.1",
        json={
            "status": "success",
            "country": "Australia",
            "city": "Sydney",
            "isp": "Cloudflare",
            "org": "APNIC",
            "lat": -33.869,
            "lon": 151.206,
            "timezone": "Australia/Sydney",
        },
        status=200,
    )

    result = geolocate_ip("1.1.1.1")

    assert result["geopy_status"] == "No data found"
    assert result["api_country"] == "Australia"
    assert result["api_city"] == "Sydney"


@responses.activate
def test_geolocate_api_failure_keeps_geopy_result(mock_geopy_success):
    responses.add(responses.GET, "http://ip-api.com/json/8.8.8.8", status=429)

    result = geolocate_ip("8.8.8.8")

    assert result["ipapi_error"] == "HTTP error 429"
    assert result["geopy_country"] == "United States"
