#!/usr/bin/env python3
"""eml-triage: read an .eml and print first-pass triage fields."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

HEADERS = ("From", "To", "Subject", "Reply-To", "Return-Path")
ORIGIN_IP_HEADERS = ("X-Originating-IP", "X-Sender-IP", "X-Source-IP")
AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc|compauth|arc)\s*=\s*([a-z]+)", re.IGNORECASE
)
URL_RE = re.compile(r"""https?://[^\s<>"')]+""", re.IGNORECASE)
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd",
    ".com", ".pif", ".jar", ".ps1", ".hta", ".lnk",
}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FROM_HOP_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
ARCHIVE_OR_EXECUTABLE_TYPES = {"application/zip", "application/x-msdownload"}
AUTH_FAILURES = {"fail", "softfail", "temperror", "permerror"}
# Brand name -> domains that legitimately send mail for it. Keep this short and
# low-ambiguity; a brand in the display name with an unrelated From domain is a
# strong impersonation signal.
BRAND_DOMAINS = {
    "microsoft": (
        "microsoft.com", "microsoftonline.com", "office.com",
        "office365.com", "outlook.com", "live.com",
    ),
    "office 365": ("microsoft.com", "office.com", "office365.com", "microsoftonline.com"),
    "outlook": ("microsoft.com", "outlook.com", "office.com"),
    "onedrive": ("microsoft.com", "onedrive.com", "live.com"),
    "home depot": ("homedepot.com",),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazonaws.com"),
    "apple": ("apple.com", "icloud.com"),
    "google": ("google.com", "googlemail.com", "gmail.com", "youtube.com"),
    "netflix": ("netflix.com",),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "linkedin": ("linkedin.com",),
    "github": ("github.com",),
    "coinbase": ("coinbase.com",),
    "venmo": ("venmo.com",),
    "irs": ("irs.gov",),
    "social security administration": ("ssa.gov",),
    "wells fargo": ("wellsfargo.com",),
}

HIGH, MEDIUM, INFO = "HIGH", "MEDIUM", "INFO"
SUMMARY_FIELDS = (
    "file",
    "from",
    "reply_to",
    "spf",
    "dkim",
    "dmarc",
    "verdict_hint",
    "finding_count",
    "attachment_count",
)


class LinkExtractor(HTMLParser):
    """Pull hrefs out of an HTML part."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for name, value in attrs:
            if name.lower() == "href" and value:
                self.hrefs.append(value.strip())


def load_message(path: str):
    """Parse a raw email file into a message object."""
    with open(path, "rb") as fh:
        return BytesParser(policy=policy.default).parse(fh)


def get_auth_results(msg) -> dict[str, list[str]]:
    """Collect every SPF/DKIM/DMARC-style verdict from all auth headers."""
    results: dict[str, list[str]] = {}
    for header in msg.get_all("Authentication-Results", []):
        for name, verdict in AUTH_RE.findall(header):
            results.setdefault(name.lower(), []).append(verdict.lower())
    return results


def get_auth_verdicts(msg) -> dict[str, str]:
    """Return the last verdict for each mechanism (kept for compatibility)."""
    return {
        name: verdicts[-1]
        for name, verdicts in get_auth_results(msg).items()
        if verdicts
    }


def first_address(header_value) -> tuple[str, str]:
    """Return (display_name, address) from a header like 'Bob <bob@x.com>'."""
    if not header_value:
        return "", ""
    try:
        name, addr = getaddresses([str(header_value)])[0]
    except IndexError:
        return "", ""
    return name.strip(), (addr or "").strip().lower()


def domain_of(address: str) -> str:
    """Return the domain part of an address, lowercased."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(">")


def find_brand_mismatch(display_name: str, from_domain: str) -> str | None:
    """Return a brand named in the display name when the From domain is unrelated."""
    if not display_name or not from_domain:
        return None
    name = display_name.lower()
    for brand, expected_domains in BRAND_DOMAINS.items():
        if not re.search(r"\b" + re.escape(brand) + r"\b", name):
            continue
        if any(
            from_domain == domain or from_domain.endswith("." + domain)
            for domain in expected_domains
        ):
            continue
        # Also accept brand-owned domains in other TLDs (paypal.co.uk, amazon.de).
        key = brand.replace(" ", "")
        if any(key in label for label in from_domain.split(".")):
            continue
        return brand
    return None


def get_originating_ips(msg) -> list[str]:
    """Return client-claimed origin IPs from X-Originating-IP style headers."""
    ips: list[str] = []
    for header in ORIGIN_IP_HEADERS:
        for value in msg.get_all(header, []):
            for ip in IP_RE.findall(str(value)):
                if ip not in ips:
                    ips.append(ip)
    return ips


def show_headers(msg) -> None:
    for name in HEADERS:
        print(f"{name:12}: {msg.get(name, '(missing)')}")
    origin_ips = get_originating_ips(msg)
    if origin_ips:
        print(f"{'Origin IP':12}: {', '.join(defang(ip) for ip in origin_ips)}")


def get_received_chain(msg) -> list[str]:
    """Return the Received headers oldest-first, whitespace folded."""
    return [" ".join(header.split()) for header in reversed(msg.get_all("Received", []))]


def get_received_hops(msg) -> list[dict[str, object]]:
    """Return the Received chain oldest-first with the sender and IPs parsed out."""
    hops = []
    for raw in reversed(msg.get_all("Received", [])):
        match = FROM_HOP_RE.search(raw)
        hops.append(
            {
                "from": match.group(1) if match else "?",
                "ips": list(dict.fromkeys(IP_RE.findall(raw))),
                "raw": " ".join(raw.split()),
            }
        )
    return hops


def show_received_chain(msg) -> None:
    headers = get_received_chain(msg)
    print("\nReceived chain (oldest first):")
    if not headers:
        print("  (none)")
        return
    for index, header in enumerate(headers, start=1):
        print(f"  [{index}] {header}")


def get_urls(msg) -> list[str]:
    """Extract HTTP(S) URLs from text and HTML parts, de-duplicated in order."""
    urls: list[str] = []

    def add(url: str) -> None:
        cleaned = url.strip().rstrip(".,;:)]}\"'")
        if cleaned and cleaned not in urls:
            urls.append(cleaned)

    for part in msg.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            body = part.get_content()
        except Exception:
            continue
        if content_type == "text/html":
            parser = LinkExtractor()
            try:
                parser.feed(body)
            except Exception:
                pass
            for href in parser.hrefs:
                if href.lower().startswith(("http://", "https://")):
                    add(href)
        for url in URL_RE.findall(body):
            add(url)
    return urls


def defang(url: str) -> str:
    return (
        url.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def show_urls(msg) -> None:
    urls = get_urls(msg)
    print("\nURLs (defanged):")
    if not urls:
        print("  (none)")
        return
    for index, url in enumerate(urls, start=1):
        print(f"  [{index}] {defang(url)}")


def get_attachments(msg) -> list[dict]:
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            {
                "filename": filename,
                "content_type": part.get_content_type(),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "double_extension": is_double_extension(filename),
            }
        )
    return attachments


def is_double_extension(filename: str) -> bool:
    lower = filename.lower()
    if lower.count(".") < 2:
        return False
    return any(lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS)


def show_attachments(msg) -> None:
    attachments = get_attachments(msg)
    print("\nAttachments:")
    if not attachments:
        print("  (none)")
        return
    for index, item in enumerate(attachments, start=1):
        flag = " [DOUBLE EXTENSION]" if item["double_extension"] else ""
        print(
            f"  [{index}] {item['filename']} "
            f"({item['content_type']}, {item['size']} bytes){flag}"
        )
        print(f"      sha256: {item['sha256']}")


def show_auth_results(msg) -> None:
    results = get_auth_results(msg)
    print("\nAuthentication:")
    for name in ("spf", "dkim", "dmarc"):
        print(f"  {name.upper():5} {', '.join(results.get(name, ['missing']))}")
    for name in ("compauth", "arc"):
        if name in results:
            print(f"  {name.upper():9} {', '.join(results[name])}")


def get_findings(msg) -> list[tuple[str, str]]:
    """Return (severity, detail) findings from headers, auth, links, and attachments."""
    findings: list[tuple[str, str]] = []

    from_name, from_addr = first_address(msg.get("From"))
    reply_name, reply_addr = first_address(msg.get("Reply-To"))
    return_addr = str(msg.get("Return-Path") or "").strip().strip("<>").lower()
    message_id = str(msg.get("Message-ID") or "")
    from_domain = domain_of(from_addr)

    if reply_addr and from_domain and domain_of(reply_addr) != from_domain:
        findings.append(
            (
                HIGH,
                f"Reply-To domain ({domain_of(reply_addr)}) differs from "
                f"From domain ({from_domain}).",
            )
        )
    if return_addr and from_domain and domain_of(return_addr) != from_domain:
        findings.append(
            (
                MEDIUM,
                f"Return-Path ({domain_of(return_addr)}) differs from From "
                f"domain ({from_domain}). Normal for mailing lists — verify.",
            )
        )
    if message_id and from_domain and "@" in message_id:
        message_id_domain = message_id.strip("<>").split("@")[-1].strip().lower()
        if message_id_domain and message_id_domain != from_domain:
            findings.append(
                (
                    MEDIUM,
                    f"Message-ID domain ({message_id_domain}) does not match "
                    f"From domain ({from_domain}).",
                )
            )
    if from_name and "@" in from_name:
        findings.append((MEDIUM, "Display name contains an email address — common spoofing trick."))
    if from_name and " " in from_name and any(
        token in from_name.lower()
        for token in ("support", "security", "admin", "helpdesk", "billing", "payroll")
    ):
        findings.append(
            (INFO, f"Display name impersonates a service function: '{from_name}'.")
        )
    brand = find_brand_mismatch(from_name, from_domain)
    if brand:
        findings.append(
            (
                HIGH,
                f"Display name mentions '{brand}' but the From domain "
                f"({from_domain}) is not a known {brand} domain — "
                "possible brand impersonation.",
            )
        )

    auth = get_auth_results(msg)
    if not auth:
        findings.append(
            (
                INFO,
                "No Authentication-Results header. SPF/DKIM/DMARC can't be "
                "verified from this file alone.",
            )
        )
    dmarc_passed = get_auth_verdicts(msg).get("dmarc") == "pass"
    for mechanism, verdicts in auth.items():
        if any(verdict in AUTH_FAILURES for verdict in verdicts):
            if dmarc_passed and mechanism in {"spf", "dkim"}:
                findings.append(
                    (
                        MEDIUM,
                        f"{mechanism.upper()} did not pass: {', '.join(verdicts)} "
                        "(DMARC passed — check if forwarded).",
                    )
                )
            else:
                findings.append(
                    (HIGH, f"{mechanism.upper()} did not pass: {', '.join(verdicts)}")
                )
        elif all(verdict == "none" for verdict in verdicts):
            findings.append(
                (MEDIUM, f"{mechanism.upper()} not present — no signature to verify.")
            )
        elif any(verdict == "pass" for verdict in verdicts):
            findings.append((INFO, f"{mechanism.upper()} passed."))

    hops = get_received_hops(msg)
    if len(hops) > 6:
        findings.append(
            (MEDIUM, f"Long Received chain ({len(hops)} hops) — possible relay or forwarding.")
        )

    for attachment in get_attachments(msg):
        if attachment["double_extension"]:
            findings.append(
                (HIGH, f"Attachment uses a double extension: {attachment['filename']}")
            )
        if attachment["content_type"] in ARCHIVE_OR_EXECUTABLE_TYPES:
            findings.append(
                (MEDIUM, "Attachment is an archive or executable — never open outside a sandbox.")
            )

    urls = get_urls(msg)
    hosts = sorted({urlparse(url).netloc.lower() for url in urls if urlparse(url).netloc})
    if len(hosts) > 5:
        findings.append(
            (INFO, f"{len(hosts)} distinct link hosts — verify legitimacy before clicking.")
        )

    return findings


def get_verdict_hint(findings: list[tuple[str, str]]) -> str:
    highs = sum(1 for level, _ in findings if level == HIGH)
    mediums = sum(1 for level, _ in findings if level == MEDIUM)
    if highs:
        return HIGH
    if mediums >= 2:
        return MEDIUM
    return "LOW"


def show_findings(msg) -> None:
    findings = get_findings(msg)
    print("\nFindings:")
    if not findings:
        print("  (none)")
    else:
        for level, detail in findings:
            print(f"  [{level:<6}] {detail}")
    print(f"\nVerdict hint: {get_verdict_hint(findings)}")


def build_report(msg, path: str) -> dict:
    """Return a JSON-serialisable report for the message."""
    findings = get_findings(msg)
    headers = {}
    for name in HEADERS:
        value = msg.get(name)
        headers[name] = str(value) if value is not None else None
    return {
        "file": path,
        "headers": headers,
        "originating_ips": get_originating_ips(msg),
        "authentication": get_auth_results(msg),
        "received_chain": get_received_chain(msg),
        "received_hops": get_received_hops(msg),
        "urls": [
            {"raw": url, "defanged": defang(url)} for url in get_urls(msg)
        ],
        "attachments": [
            {
                "filename": item["filename"],
                "content_type": item["content_type"],
                "size_bytes": item["size"],
                "sha256": item["sha256"],
                "double_extension": item["double_extension"],
            }
            for item in get_attachments(msg)
        ],
        "findings": [
            {"severity": level, "detail": detail} for level, detail in findings
        ],
        "verdict_hint": get_verdict_hint(findings),
    }


def summarize_report(report: dict) -> dict:
    """Return the one-row-per-message summary used by bulk mode."""
    auth = report["authentication"]
    return {
        "file": report["file"],
        "from": report["headers"].get("From") or "",
        "reply_to": report["headers"].get("Reply-To") or "",
        "spf": ", ".join(auth.get("spf", [])) or "missing",
        "dkim": ", ".join(auth.get("dkim", [])) or "missing",
        "dmarc": ", ".join(auth.get("dmarc", [])) or "missing",
        "verdict_hint": report["verdict_hint"],
        "finding_count": len(report["findings"]),
        "attachment_count": len(report["attachments"]),
    }


def find_eml_files(directory: str) -> list[Path]:
    base = Path(directory)
    return sorted(
        (
            path
            for path in base.iterdir()
            if path.is_file() and path.suffix.lower() == ".eml"
        ),
        key=lambda path: path.name.lower(),
    )


def write_csv(rows: list[dict]) -> None:
    writer = csv.DictWriter(
        sys.stdout, fieldnames=SUMMARY_FIELDS, lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(rows)


def run_bulk(directory: str, csv_mode: bool = True) -> int:
    base = Path(directory)
    if not base.is_dir():
        print(f"Error: not a directory: {directory}", file=sys.stderr)
        return 2
    files = find_eml_files(directory)
    if not files:
        print(f"Error: no .eml files found in {directory}", file=sys.stderr)
        return 2

    rows = []
    errors = 0
    for file in files:
        try:
            report = build_report(load_message(str(file)), str(file))
        except Exception as exc:
            print(f"Error: {file}: {exc}", file=sys.stderr)
            errors += 1
            continue
        rows.append(summarize_report(report))

    if csv_mode:
        write_csv(rows)
    else:
        print(json.dumps(rows, indent=2))
    return 1 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read an .eml and print first-pass phishing triage fields."
    )
    parser.add_argument(
        "path", nargs="?", help="path to the .eml file, or '-' for stdin"
    )
    parser.add_argument(
        "--dir", dest="directory", help="analyze every .eml file in this directory"
    )
    parser.add_argument(
        "--csv", action="store_true", help="write one CSV row per message"
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()

    if args.directory and args.path:
        parser.error("use either a path or --dir, not both")
    if not args.directory and not args.path:
        parser.error("provide a path or --dir")
    if args.csv and args.json:
        parser.error("choose --csv or --json, not both")

    if args.directory:
        return run_bulk(args.directory, csv_mode=not args.json)

    try:
        if args.path == "-":
            raw = sys.stdin.buffer.read()
            msg = BytesParser(policy=policy.default).parsebytes(raw)
        else:
            msg = load_message(args.path)
    except FileNotFoundError:
        print(f"Error: file not found: {args.path}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: could not parse message: {exc}", file=sys.stderr)
        return 1

    report = build_report(msg, args.path)
    if args.csv:
        write_csv([summarize_report(report)])
        return 0
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"File: {args.path}")
    show_headers(msg)
    show_received_chain(msg)
    show_auth_results(msg)
    show_urls(msg)
    show_attachments(msg)
    show_findings(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
