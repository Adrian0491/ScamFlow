from unittest.mock import Mock, patch

import pytest

from scamFlow.scamFlow_networking.safe_browsing import SafeBrowsingChecker

POST_PATH = "scamFlow.scamFlow_networking.safe_browsing.requests.post"


@pytest.fixture
def api_key(monkeypatch):
    monkeypatch.setattr(SafeBrowsingChecker, "API_KEY", "dummy_key")


def test_no_urls_returns_empty_result():
    assert SafeBrowsingChecker([]).check_urls() == {"Checked": 0, "Flagged": []}


def test_missing_api_key_returns_error(monkeypatch):
    monkeypatch.setattr(SafeBrowsingChecker, "API_KEY", "")

    result = SafeBrowsingChecker(["https://example.com"]).check_urls()

    assert "GOOGLE_SAFE_BROWSING_API_KEY" in result["Error"]


def test_duplicate_urls_are_deduplicated():
    checker = SafeBrowsingChecker(["https://a.example", "https://a.example", None, "https://b.example"])

    assert checker.urls == ["https://a.example", "https://b.example"]


def test_flagged_urls_are_returned(api_key):
    response = Mock()
    response.json.return_value = {
        "matches": [
            {
                "threat": {"url": "https://bad.example/login"},
                "threatType": "SOCIAL_ENGINEERING",
                "platformType": "ANY_PLATFORM",
            }
        ]
    }
    with patch(POST_PATH, return_value=response) as mock_post:
        result = SafeBrowsingChecker(["https://bad.example/login", "https://ok.example"]).check_urls()

    assert result["Checked"] == 2
    assert result["Flagged"] == [
        {
            "url": "https://bad.example/login",
            "threatType": "SOCIAL_ENGINEERING",
            "platformType": "ANY_PLATFORM",
        }
    ]
    sent_entries = mock_post.call_args.kwargs["json"]["threatInfo"]["threatEntries"]
    assert sent_entries == [{"url": "https://bad.example/login"}, {"url": "https://ok.example"}]


def test_clean_urls_return_no_flags(api_key):
    response = Mock()
    response.json.return_value = {}
    with patch(POST_PATH, return_value=response):
        result = SafeBrowsingChecker(["https://ok.example"]).check_urls()

    assert result == {"Checked": 1, "Flagged": []}


def test_http_error_returns_error(api_key):
    response = Mock()
    response.raise_for_status.side_effect = Exception("403 Forbidden")
    with patch(POST_PATH, return_value=response):
        result = SafeBrowsingChecker(["https://ok.example"]).check_urls()

    assert result == {"Error": "403 Forbidden"}
