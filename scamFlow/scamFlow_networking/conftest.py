from unittest.mock import Mock

import pytest

GEOPY_GEOCODE = "scamFlow.scamFlow_networking.ip_geolocation.geolocator.geocode"


@pytest.fixture
def mock_geopy_success(monkeypatch):
    mock_location = Mock()
    mock_location.address = "1600 Pennsylvania Ave NW, Washington, DC"
    mock_location.latitude = 38.8977
    mock_location.longitude = -77.0365
    mock_location.raw = {"country": "United States"}

    def fake_geocode(ip):
        return mock_location if ip in ["8.8.8.8", "1.1.1.1"] else None

    monkeypatch.setattr(GEOPY_GEOCODE, fake_geocode)
