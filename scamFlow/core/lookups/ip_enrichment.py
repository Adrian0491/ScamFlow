import glob
import ipaddress
import json
import os
import sys
import whois

from ipwhois import IPWhois
from typing import Dict, Optional

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../..')))

from scamFlow.core.lookups import http_client
from scamFlow.logging.log_indexing import Logging

# Define the folder containing parsed JSON files
JSON_DIR = "scamFlow/JSON_Output"
log = Logging()

def _validate_ip(ip: str) -> Optional[str]:
    """Return an error message if ip is not a well-formed IP address, else None."""
    try:
        ipaddress.ip_address(ip)
        return None
    except (ValueError, TypeError):
        return f"Invalid IP address: {ip!r}"

class IPEnricher:
    """
    A utility class to enrich IP address metadata using the ip-api.com service.

    It retrieves geolocation, ISP, organization, and ASN information for a given IP
    which can assist in identifying infrastructure used in scam or phishing activity.
    """
    def __init__(self, ip_address: str):
        self.ip = ip_address
        self.data: Dict[str, Optional[str]] = {}


    def enrich_ip(self) -> Dict[str, Optional[str]]:
        error = _validate_ip(self.ip)
        if error:
            self.data = {"Error": error}
            return self.data
        try:
            response = http_client.get(
                f"http://ip-api.com/json/{self.ip}?fields=status,message,continent,country,regionName,city,isp,org,asname,query"
            )
            result = response.json()
            if result.get("status") == "success":
                self.data = {
                    "IP": result.get("query"),
                    "Continent": result.get("continent"),
                    "Country": result.get("country"),
                    "Region": result.get("regionName"),
                    "City": result.get("city"),
                    "ISP": result.get("isp"),
                    "Organization": result.get("org"),
                    "AS Name": result.get("asname")
                }
            else:
                self.data = {"Error": result.get("message", "Unknown failure")}
                log.warning(f"IP enrichment failed for {self.ip}: {result.get('message')}")
        except Exception as e:
            self.data = {"Error": str(e)}
            log.error(f"Unexpected error occurred while enriching IP {self.ip}: {e}")
        return self.data

class AbuseChecker:
    """
    Checks if the IP has been reported for malicious activity using the Abuse IPDB API.
    Returns abuse confidence score, number of reports and the country.
    """
    API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")  # set the ABUSEIPDB_API_KEY env var
    API_URL = "https://api.abuseipdb.com/api/v2/check"


    def __init__(self, ip: str):
        self.ip = ip
        self.headers = {
            "Key": self.API_KEY,
            "Accept": "application/json"
        }
        self.data: Dict[str, Optional[str]] = {}

    def abuse_checker(self) -> Dict[str, Optional[str]]:
        error = _validate_ip(self.ip)
        if error:
            self.data = {"Error": error}
            return self.data
        if not self.API_KEY:
            self.data = {"Error": "AbuseIPDB API key not set in environment variable ABUSEIPDB_API_KEY"}
            return self.data
            log.warning("AbuseIPDB API key not set in environment variable ABUSEIPDB_API_KEY")
        try:
            response = http_client.get(
                self.API_URL,
                headers=self.headers,
                params={"ipAddress": self.ip, "maxAgeInDays": 90}
            )
            result = response.json()["data"]
            self.data = {
                "Abuse Score": str(result.get("abuseConfidenceScore")),
                "Reported Times": str(result.get("totalReports")),
                "Last Reported": result.get("lastReportedAt"),
                "Abuse Country": result.get("countryCode"),
            }
        except Exception as e:
            self.data = {"Error": str(e)}
            log.error(f"Unexpected error occurred while checking abuse for IP {self.ip}: {e}")
        return self.data

class GeoLocator:
    """
    Uses ipinfo.io to fetch geolocation, hosting type and privacy info.
    Includes detection of VPN, hosting provider or Tor exit node.
    """
    TOKEN = os.getenv("IPINFO_TOKEN", "")  # set the IPINFO_TOKEN env var
    API_URL = "https://ipinfo.io"

    def __init__(self, ip_address: str):
        self.ip = ip_address
        self.data: Dict[str, Optional[str]] = {}

    def lookup_geo(self) -> Dict[str, Optional[str]]:
        error = _validate_ip(self.ip)
        if error:
            self.data = {"Error": error}
            return self.data
        try:
            response = http_client.get(f"{self.API_URL}/{self.ip}?token={self.TOKEN}")
            result = response.json()
            self.data = {
                "IP": result.get("ip"),
                "City": result.get("city"),
                "Region": result.get("region"),
                "Country": result.get("country"),
                "Org": result.get("org"),
                "Hostname": result.get("hostname"),
                "Anycast": str(result.get("anycast")),
                "Bogon": str(result.get("bogon")),
                "Privacy": str(result.get("privacy")),
            }
        except Exception as e:
            log.error(f"Unexpected error occurred while looking up geo for IP {self.ip}: {e}")
            self.data = {"Error": str(e)}
        return self.data

class WhoisLookup:
    """
    Looks up WHOIS/RDAP registration data for a domain (via python-whois) and/or
    an IP address (via IPWhois/RDAP), to help identify who registered the
    infrastructure behind a scam campaign.
    """
    def __init__(self, domain: str = "", ip: str = ""):
        self.domain = domain
        self.ip = ip

    def domain_whois(self) -> Dict[str, Optional[str]]:
        if not self.domain:
            return {"Error": "No domain provided"}
        try:
            result = whois.whois(self.domain)
            return {
                "Registrar": result.get("registrar"),
                "Creation Date": str(result.get("creation_date")),
                "Expiration Date": str(result.get("expiration_date")),
                "Name Servers": result.get("name_servers"),
                "Org": result.get("org"),
                "Country": result.get("country"),
            }
        except Exception as e:
            log.error(f"Unexpected error occurred while looking up WHOIS for domain {self.domain}: {e}")
            return {"Error": str(e)}

    def ip_whois(self) -> Dict[str, Optional[str]]:
        error = _validate_ip(self.ip) if self.ip else "No IP provided"
        if error:
            return {"Error": error}
        try:
            result = IPWhois(self.ip).lookup_rdap(depth=1)
            network = result.get("network") or {}
            return {
                "ASN": result.get("asn"),
                "ASN Description": result.get("asn_description"),
                "ASN Country Code": result.get("asn_country_code"),
                "Network Name": network.get("name"),
                "Network CIDR": network.get("cidr"),
            }
        except Exception as e:
            log.error(f"Unexpected error occurred while looking up WHOIS for IP {self.ip}: {e}")
            return {"Error": str(e)}

    def to_dict(self) -> Dict[str, Dict[str, Optional[str]]]:
        result = {}
        if self.domain:
            result["Domain WHOIS"] = self.domain_whois()
        if self.ip:
            result["IP WHOIS"] = self.ip_whois()
        return result

if __name__ == "__main__":
    json_files = glob.glob(os.path.join(JSON_DIR, "*.json"))

    for json_file in json_files:
        print(f"\n🔍 Processing: {os.path.basename(json_file)}")
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            ip = data.get("X-Originating-Ip")

            if ip:
                results = {}

                enricher = IPEnricher(ip)
                results["IPEnricher"] = enricher.enrich_ip()

                abuse = AbuseChecker(ip)
                results["AbuseChecker"] = abuse.abuse_checker()

                locator = GeoLocator(ip)
                results["GeoLocator"] = locator.lookup_geo()

                print(json.dumps(results, indent=4))  # ✅ Correct usage

                output_file = os.path.splitext(json_file)[0] + "_enriched.json"
                with open(output_file, "w", encoding="utf-8") as outf:
                    json.dump(results, outf, indent=4)
            else:
                print("[INFO] No X-Originating-Ip found.")
        except Exception as e:
            print(f"[ERROR] Failed to process {json_file}: {e}")
