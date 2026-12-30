import unittest
from unittest.mock import patch, Mock

from scamFlow.core.lookups.ip_enrichment import IPEnricher, AbuseChecker, GeoLocator

HTTP_GET = 'scamFlow.core.lookups.http_client.get'


class TestIPEnricher(unittest.TestCase):
    @patch(HTTP_GET)
    def test_enrich_ip_success(self, mock_get):
        mock_response = Mock()
        mock_response.json.return_value = {
            "status": "success",
            "query": "8.8.8.8",
            "continent": "North America",
            "country": "United States",
            "regionName": "California",
            "city": "Mountain View",
            "isp": "Google LLC",
            "org": "Google Public DNS",
            "asname": "AS15169 Google LLC"
        }
        mock_get.return_value = mock_response

        enricher = IPEnricher("8.8.8.8")
        result = enricher.enrich_ip()

        self.assertEqual(result["IP"], "8.8.8.8")
        self.assertEqual(result["City"], "Mountain View")
        self.assertTrue(mock_get.call_args.args[0].startswith("http://ip-api.com/json/8.8.8.8?fields="))

    @patch(HTTP_GET)
    def test_enrich_ip_reports_api_failure_message(self, mock_get):
        mock_get.return_value.json.return_value = {"status": "fail", "message": "reserved range"}

        self.assertEqual(IPEnricher("8.8.8.8").enrich_ip(), {"Error": "reserved range"})

    @patch(HTTP_GET, side_effect=TimeoutError("timed out"))
    def test_enrich_ip_reports_network_errors(self, mock_get):
        self.assertEqual(IPEnricher("8.8.8.8").enrich_ip(), {"Error": "timed out"})


class TestAbuseChecker(unittest.TestCase):
    @patch(HTTP_GET)
    def test_abuse_checker_success(self, mock_get):
        mock_response = Mock()
        mock_response.json.return_value = {
            "data": {
                "abuseConfidenceScore": 10,
                "totalReports": 5,
                "lastReportedAt": "2023-11-01T12:00:00Z",
                "countryCode": "US"
            }
        }
        mock_get.return_value = mock_response

        with patch.object(AbuseChecker, 'API_KEY', "dummy_api_key"):
            checker = AbuseChecker("8.8.8.8")
            result = checker.abuse_checker()

        self.assertEqual(result["Abuse Score"], "10")
        self.assertEqual(result["Abuse Country"], "US")
        
    @patch(HTTP_GET)
    def test_abuse_checker_without_key_skips_the_call(self, mock_get):
        with patch.object(AbuseChecker, 'API_KEY', ""):
            result = AbuseChecker("8.8.8.8").abuse_checker()

        self.assertEqual(result, {"Error": "No AbuseIPDB API key set (ABUSEIPDB_API_KEY)"})
        mock_get.assert_not_called()

    @patch(HTTP_GET)
    def test_abuse_checker_sends_key_header_and_query(self, mock_get):
        mock_get.return_value.json.return_value = {"data": {}}

        with patch.object(AbuseChecker, 'API_KEY', "dummy_api_key"):
            AbuseChecker("8.8.8.8").abuse_checker()

        self.assertEqual(mock_get.call_args.args[0], "https://api.abuseipdb.com/api/v2/check")
        self.assertEqual(mock_get.call_args.kwargs["headers"]["Key"], "dummy_api_key")
        self.assertEqual(mock_get.call_args.kwargs["params"], {"ipAddress": "8.8.8.8", "maxAgeInDays": 90})

    @patch(HTTP_GET)
    def test_abuse_checker_without_key_reports_missing_data(self, mock_get):
        mock_get.return_value.json.return_value = {"errors": [{"detail": "Authentication failed"}]}

        self.assertEqual(AbuseChecker("8.8.8.8").abuse_checker(), {"Error": "'data'"})


class TestGeoLocator(unittest.TestCase):
    @patch(HTTP_GET)
    def test_geo_locator_success(self, mock_get):
        mock_response = Mock()
        mock_response.json.return_value = {
            "ip": "8.8.8.8",
            "city": "Mountain View",
            "region": "California",
            "country": "US",
            "org": "Google LLC",
            "hostname": "dns.google",
            "anycast": True,
            "bogon": False,
            "privacy": {"vpn": False}
        }
        mock_get.return_value = mock_response

        with patch.object(GeoLocator, 'TOKEN', "dummy_token"):
            locator = GeoLocator("8.8.8.8")
            result = locator.lookup_geo()

        self.assertEqual(result["IP"], "8.8.8.8")
        self.assertEqual(result["City"], "Mountain View")
        self.assertEqual(mock_get.call_args.args[0], "https://ipinfo.io/8.8.8.8?token=dummy_token")


if __name__ == '__main__':
    unittest.main()
