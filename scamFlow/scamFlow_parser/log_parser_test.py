import json
import os
import tempfile
import unittest

from scamFlow.scamFlow_parser.log_parser import LogParser


class LogParserTesting(unittest.TestCase):
    """Main class for unit testing"""

    def setUp(self):
        self.test_mail = (
            "From: attacker@malicious.com\n"
            "Reply-To: scam@fraud.net\n"
            "Subject: Urgent Job Offer\n"
            "Return-Path: <bounce@spoofed.net>\n"
            "X-Originating-Ip: [10.0.0.1]\n"
            "Received-SPF: fail\n"
            "DKIM-Signature: some_dkim_value\n"
            "Authentication-Result: fail\n"
            "\n"
            "Links: https://scamlink.net/verify"
        )
        self.parser = LogParser(raw_email=self.test_mail)

    def test_header_extraction(self):
        result = self.parser.extract_all()

        self.assertEqual(result["From"], "attacker@malicious.com")
        self.assertEqual(result["Reply-To"], "scam@fraud.net")
        self.assertEqual(result["Subject"], "Urgent Job Offer")
        self.assertEqual(result["Return-Path"], "<bounce@spoofed.net>")
        self.assertEqual(result["X-Originating-Ip"], "10.0.0.1")
        self.assertEqual(result["SPF"], "fail")
        self.assertEqual(result["DKIM"], "some_dkim_value")

    def test_link_extraction(self):
        result = self.parser.extract_all()

        self.assertIn("https://scamlink.net/verify", result["Links"])

    def test_json_export(self):
        self.parser.extract_all()

        with tempfile.TemporaryDirectory() as tmp:
            output_path = os.path.join(tmp, "test_output.json")
            self.parser.save_to_json(output_path)
            with open(output_path, "r", encoding="utf-8") as f:
                exported = json.load(f)

        self.assertEqual(exported["From"], "attacker@malicious.com")
        self.assertIn("https://scamlink.net/verify", exported["Links"])

    def test_sanitize_for_log_strips_line_breaks_and_control_chars(self):
        forged = "attacker@x.com\r\n[INFO] fake success\x00"

        cleaned = LogParser._sanitize_for_log(forged)

        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertEqual(cleaned, "attacker@x.com [INFO] fake success")

    def test_sanitize_for_log_passes_none_through(self):
        self.assertIsNone(LogParser._sanitize_for_log(None))

    def test_link_extraction_keeps_phishing_url_characters(self):
        self.parser.raw_email = "Click https://evil.example/a~b+c%28d%29?x=1&y=2#frag now"

        self.parser.extract_links()

        self.assertEqual(
            self.parser.parsed_data["Links"],
            ["https://evil.example/a~b+c%28d%29?x=1&y=2#frag"],
        )

    def test_link_extraction_stops_at_angle_bracket_and_quote(self):
        self.parser.raw_email = '<a href="https://evil.example/login">x</a>'

        self.parser.extract_links()

        self.assertEqual(self.parser.parsed_data["Links"], ["https://evil.example/login"])


if __name__ == "__main__":
    unittest.main()
