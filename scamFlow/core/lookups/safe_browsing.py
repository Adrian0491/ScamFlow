import os
import sys

from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../..')))

from scamFlow.core.lookups import http_client


class SafeBrowsingChecker:
    """
    Checks extracted URLs against the Google Safe Browsing v4 API to flag
    known malware, phishing (social engineering) or unwanted-software links.
    """
    API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")  # set the GOOGLE_SAFE_BROWSING_API_KEY env var
    API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]

    def __init__(self, urls: List[str]):
        self.urls = list(dict.fromkeys(u for u in (urls or []) if u))

    def check_urls(self) -> Dict[str, Optional[str, Any]]:
        if not self.urls:
            return {"Checked": 0, "Flagged": []}
        if not self.API_KEY:
            return {"Error": "No Google Safe Browsing API key set (GOOGLE_SAFE_BROWSING_API_KEY)"}

        body = {
            "client": {"clientId": "scamflow", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": self.THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url in self.urls],
            },
        }
        try:
            response = http_client.post(self.API_URL, params={"key": self.API_KEY}, json_body=body, timeout=10)
            response.raise_for_status()
            matches = response.json().get("matches", [])
            flagged = [
                {
                    "url": match.get("threat", {}).get("url"),
                    "threatType": match.get("threatType"),
                    "platformType": match.get("platformType"),
                }
                for match in matches
            ]
            return {"Checked": len(self.urls), "Flagged": flagged}
        except Exception as e:
            return {"Error": str(e)}


if __name__ == "__main__":
    result = SafeBrowsingChecker(["http://malware.testing.google.test/testing/malware/"]).check_urls()
    print(result)
