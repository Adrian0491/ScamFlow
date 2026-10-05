from unittest.mock import Mock, patch

import pytest

from scamFlow.scamFlow_networking.ip_enrichment import (
    AbuseChecker,
    GeoLocator,
    IPEnricher,
    WhoisLookup,
)
from scamFlow.scamFlow_networking.ip_geolocation import geolocate_ip

WHOIS_PATH = "scamFlow.scamFlow_networking.ip_enrichment.whois.whois"
IPWHOIS_PATH = "scamFlow.scamFlow_networking.ip_enrichment.IPWhois"
REQUESTS_GET = "scamFlow.scamFlow_networking.ip_enrichment.requests.get"


@pytest.fixture
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network call attempted with an invalid IP")

    monkeypatch.setattr("scamFlow.scamFlow_networking.ip_enrichment.requests.get", forbidden)
    monkeypatch.setattr("scamFlow.scamFlow_networking.ip_geolocation.requests.get", forbidden)


def test_domain_whois_success():
    record = {
        "registrar": "Example Registrar",
        "creation_date": "2020-01-01",
        "expiration_date": "2030-01-01",
        "name_servers": ["ns1.example.com"],
        "org": "Example Org",
        "country": "US",
    }
    with patch(WHOIS_PATH, return_value=record):
        result = WhoisLookup(domain="example.com").domain_whois()

    assert result["Registrar"] == "Example Registrar"
    assert result["Country"] == "US"
    assert result["Name Servers"] == ["ns1.example.com"]


def test_domain_whois_error_is_reported():
    with patch(WHOIS_PATH, side_effect=Exception("lookup timed out")):
        result = WhoisLookup(domain="example.com").domain_whois()

    assert result == {"Error": "lookup timed out"}


def test_domain_whois_without_domain():
    assert WhoisLookup().domain_whois() == {"Error": "No domain provided"}


def test_ip_whois_success():
    rdap = {
        "asn": "15169",
        "asn_description": "GOOGLE",
        "asn_country_code": "US",
        "network": {"name": "GOOGLE", "cidr": "8.8.8.0/24"},
    }
    with patch(IPWHOIS_PATH) as mock_ipwhois:
        mock_ipwhois.return_value.lookup_rdap.return_value = rdap
        result = WhoisLookup(ip="8.8.8.8").ip_whois()

    mock_ipwhois.assert_called_once_with("8.8.8.8")
    assert result["ASN"] == "15169"
    assert result["Network CIDR"] == "8.8.8.0/24"


def test_ip_whois_rejects_invalid_ip_without_network(no_network):
    with patch(IPWHOIS_PATH) as mock_ipwhois:
        result = WhoisLookup(ip="not-an-ip").ip_whois()

    mock_ipwhois.assert_not_called()
    assert "Invalid IP address" in result["Error"]


def test_to_dict_includes_only_requested_lookups():
    with patch(WHOIS_PATH, return_value={}), patch(IPWHOIS_PATH) as mock_ipwhois:
        mock_ipwhois.return_value.lookup_rdap.return_value = {}
        both = WhoisLookup(domain="example.com", ip="8.8.8.8").to_dict()
        domain_only = WhoisLookup(domain="example.com").to_dict()

    assert set(both) == {"Domain WHOIS", "IP WHOIS"}
    assert set(domain_only) == {"Domain WHOIS"}
    assert WhoisLookup().to_dict() == {}


@pytest.mark.parametrize("bad_ip", ["not-an-ip", "", "999.1.1.1", "8.8.8.8/24"])
def test_ip_enricher_rejects_invalid_ip(bad_ip, no_network):
    result = IPEnricher(bad_ip).enrich_ip()

    assert "Invalid IP address" in result["Error"]


def test_abuse_checker_rejects_invalid_ip(no_network):
    result = AbuseChecker("example.com").abuse_checker()

    assert "Invalid IP address" in result["Error"]


def test_geo_locator_rejects_invalid_ip(no_network):
    result = GeoLocator("../../etc/passwd").lookup_geo()

    assert "Invalid IP address" in result["Error"]


def test_geolocate_ip_rejects_invalid_ip_without_network(no_network):
    result = geolocate_ip("not-an-ip")

    assert "Invalid IP address" in result["error"]
    assert "timestamp" in result


def test_valid_ip_reaches_the_network():
    response = Mock()
    response.json.return_value = {"status": "success", "query": "8.8.8.8", "country": "US"}
    with patch(REQUESTS_GET, return_value=response) as mock_get:
        result = IPEnricher("8.8.8.8").enrich_ip()

    mock_get.assert_called_once()
    assert result["Country"] == "US"
