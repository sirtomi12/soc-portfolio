"""Tests for the eml-triage analyzer."""

import csv
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

import analyze

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
SAMPLE = SAMPLES_DIR / "phish.example.eml"
BENIGN = SAMPLES_DIR / "benign.example.eml"
FORWARDED = SAMPLES_DIR / "forwarded-legit.example.eml"
MISSING_AUTH = SAMPLES_DIR / "missing-auth.example.eml"
SAFE_ARCHIVE = SAMPLES_DIR / "safe-archive.example.eml"
ANALYZE = Path(__file__).with_name("analyze.py")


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

    def test_attachment_hashes_are_calculated(self):
        attachments = analyze.get_attachments(self.msg)
        secure = next(
            item for item in attachments if item["filename"] == "Secure_Message.pdf.exe"
        )
        self.assertEqual(
            secure["sha256"],
            "e26cf1e145466d06c701aaa901fdc0995c1d452a12bffb401d6e463067edeb62",
        )

    def test_json_report_contains_expected_fields(self):
        report = analyze.build_report(self.msg, str(SAMPLE))
        self.assertEqual(report["headers"]["Return-Path"], "<bounce@spamrelay.ru>")
        self.assertEqual(report["authentication"]["spf"], ["fail"])
        self.assertEqual(
            report["urls"][0]["defanged"],
            "hxxp://micros0ft-support[.]com/owa/auth/verify?session=8842",
        )
        self.assertEqual(report["attachments"][0]["sha256"][:8], "e26cf1e1")
        self.assertEqual(report["verdict_hint"], "HIGH")
        self.assertTrue(
            any("Reply-To domain" in finding["detail"] for finding in report["findings"])
        )
        self.assertIn('"file"', json.dumps(report))

    def test_findings_flag_header_mismatch(self):
        findings = analyze.get_findings(self.msg)
        self.assertTrue(
            any(
                level == "HIGH" and "Reply-To domain" in detail
                for level, detail in findings
            )
        )

    def test_received_hops_have_sender_and_ips(self):
        hops = analyze.get_received_hops(self.msg)
        self.assertEqual(len(hops), 3)
        self.assertIn("192.0.2.19", hops[0]["ips"])

    def test_originating_ip_is_extracted_and_defanged(self):
        raw = (
            b"From: A <a@example.com>\r\n"
            b"X-Originating-IP: [103.234.236.83]\r\n"
            b"Content-Type: text/plain\r\n\r\nhello"
        )
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        self.assertEqual(analyze.get_originating_ips(msg), ["103.234.236.83"])
        report = analyze.build_report(msg, "inline")
        self.assertEqual(report["originating_ips"], ["103.234.236.83"])
        out = io.StringIO()
        with redirect_stdout(out):
            analyze.show_headers(msg)
        self.assertIn("103[.]234[.]236[.]83", out.getvalue())

    def test_brand_impersonation_is_flagged(self):
        self.assertEqual(
            analyze.find_brand_mismatch("Thank you! Home Depot", "teckbe.com"),
            "home depot",
        )
        self.assertEqual(
            analyze.find_brand_mismatch("Microsoft 365 Security", "micros0ft-support.com"),
            "microsoft",
        )
        self.assertIsNone(analyze.find_brand_mismatch("Home Depot", "homedepot.com"))
        self.assertIsNone(analyze.find_brand_mismatch("Jane Doe", "example-corp.com"))
        self.assertTrue(
            any(
                level == "HIGH" and "brand impersonation" in detail
                for level, detail in analyze.get_findings(self.msg)
            )
        )

    def test_multiple_authentication_headers_and_html_links(self):
        raw = (
            b"From: A <a@example.com>\r\n"
            b"Authentication-Results: mx1; spf=fail; dkim=none\r\n"
            b"Authentication-Results: mx2; spf=pass\r\n"
            b"Content-Type: text/html\r\n\r\n"
            b'<a href="https://bad.example/x">click</a>'
        )
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        results = analyze.get_auth_results(msg)
        self.assertEqual(results["spf"], ["fail", "pass"])
        self.assertIn("https://bad.example/x", analyze.get_urls(msg))

    def test_benign_sample_stays_low(self):
        msg = analyze.load_message(str(BENIGN))
        report = analyze.build_report(msg, str(BENIGN))
        self.assertEqual(report["verdict_hint"], "LOW")
        self.assertFalse(any(item["severity"] == "HIGH" for item in report["findings"]))

    def test_forwarded_sample_is_not_high(self):
        msg = analyze.load_message(str(FORWARDED))
        report = analyze.build_report(msg, str(FORWARDED))
        self.assertNotEqual(report["verdict_hint"], "HIGH")
        self.assertEqual(report["verdict_hint"], "MEDIUM")
        self.assertFalse(any(item["severity"] == "HIGH" for item in report["findings"]))
        self.assertTrue(
            any(
                item["severity"] == "MEDIUM"
                and "SPF did not pass" in item["detail"]
                and "DMARC passed" in item["detail"]
                for item in report["findings"]
            )
        )

    def test_missing_auth_header_is_reported_not_fatal(self):
        msg = analyze.load_message(str(MISSING_AUTH))
        report = analyze.build_report(msg, str(MISSING_AUTH))
        self.assertEqual(report["verdict_hint"], "LOW")
        self.assertTrue(
            any(
                item["severity"] == "INFO"
                and "No Authentication-Results" in item["detail"]
                for item in report["findings"]
            )
        )

    def test_safe_archive_attachment_is_medium_not_high(self):
        msg = analyze.load_message(str(SAFE_ARCHIVE))
        report = analyze.build_report(msg, str(SAFE_ARCHIVE))
        self.assertEqual(report["verdict_hint"], "LOW")
        self.assertEqual(len(report["attachments"]), 1)
        self.assertTrue(
            any(
                item["severity"] == "MEDIUM"
                and "archive or executable" in item["detail"]
                for item in report["findings"]
            )
        )
        self.assertFalse(any(item["severity"] == "HIGH" for item in report["findings"]))

    def test_bulk_csv_mode(self):
        result = subprocess.run(
            [sys.executable, str(ANALYZE), "--dir", str(SAMPLES_DIR), "--csv"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = list(csv.DictReader(result.stdout.splitlines()))
        self.assertEqual(len(rows), 5)
        by_name = {Path(row["file"]).name: row for row in rows}
        self.assertEqual(by_name["phish.example.eml"]["verdict_hint"], "HIGH")
        self.assertEqual(by_name["benign.example.eml"]["verdict_hint"], "LOW")
        self.assertEqual(
            by_name["forwarded-legit.example.eml"]["verdict_hint"], "MEDIUM"
        )
        self.assertEqual(by_name["missing-auth.example.eml"]["verdict_hint"], "LOW")
        self.assertEqual(by_name["safe-archive.example.eml"]["verdict_hint"], "LOW")
        self.assertEqual(by_name["phish.example.eml"]["spf"], "fail")
        self.assertEqual(by_name["phish.example.eml"]["finding_count"], "9")

    def test_bulk_json_mode(self):
        result = subprocess.run(
            [sys.executable, str(ANALYZE), "--dir", str(SAMPLES_DIR), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(len(data), 5)
        self.assertIsInstance(data[0]["finding_count"], int)
        self.assertEqual(
            {row["verdict_hint"] for row in data}, {"HIGH", "LOW", "MEDIUM"}
        )

    def test_bulk_continues_after_bad_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            shutil.copy(BENIGN, tmp / "good.eml")
            (tmp / "bad.eml").write_text("not an email")

            real_loader = analyze.load_message

            def loader(path):
                if Path(path).name == "bad.eml":
                    raise ValueError("boom")
                return real_loader(path)

            out = io.StringIO()
            err = io.StringIO()
            with (
                patch.object(analyze, "load_message", side_effect=loader),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                code = analyze.run_bulk(str(tmp), csv_mode=True)

            self.assertEqual(code, 1)
            self.assertIn("bad.eml", err.getvalue())
            rows = list(csv.DictReader(out.getvalue().splitlines()))
            self.assertEqual(len(rows), 1)
            self.assertEqual(Path(rows[0]["file"]).name, "good.eml")


if __name__ == "__main__":
    unittest.main()
