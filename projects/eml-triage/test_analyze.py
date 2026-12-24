"""Tests for the eml-triage analyzer."""

import unittest
from pathlib import Path

import analyze

SAMPLE = Path(__file__).resolve().parents[2] / "samples" / "phish.example.eml"


class TestEmlTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.msg = analyze.load_message(str(SAMPLE))

    def test_auth_verdicts(self):
        results = analyze.get_auth_verdicts(self.msg)
        self.assertEqual(results.get("spf"), "fail")
        self.assertEqual(results.get("dkim"), "none")
        self.assertEqual(results.get("dmarc"), "fail")

    def test_received_chain_is_present(self):
        self.assertGreaterEqual(len(self.msg.get_all("Received", [])), 3)

    def test_urls_are_extracted_and_defanged(self):
        urls = analyze.get_urls(self.msg)
        self.assertTrue(any("micros0ft-support.com" in url for url in urls))
        self.assertTrue(any(analyze.defang(url).startswith("hxxp") for url in urls))

    def test_double_extension_attachment_is_flagged(self):
        attachments = analyze.get_attachments(self.msg)
        names = [item["filename"] for item in attachments]
        self.assertIn("Secure_Message.pdf.exe", names)
        self.assertTrue(analyze.is_double_extension("Secure_Message.pdf.exe"))

    def test_ordinary_files_are_not_flagged(self):
        self.assertFalse(analyze.is_double_extension("report.pdf"))
        self.assertFalse(analyze.is_double_extension("data.zip"))


if __name__ == "__main__":
    unittest.main()
