#!/usr/bin/env python3
"""
header_parser.py — offline .eml analyzer for phishing triage.

Parses an email file (or stdin) and reports the things a tier-1 analyst
checks first: authentication results, header mismatches, the Received
chain, extracted URLs, and attachments.

Usage:
    python3 header_parser.py sample.eml
    cat sample.eml | python3 header_parser.py -
    python3 header_parser.py sample.eml --json > report.json

No third-party dependencies. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlparse

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"""https?://[^\s<>"')]+""", re.IGNORECASE)
AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc|compauth|arc)\s*=\s*([a-z]+)", re.IGNORECASE
)
FROM_HOP_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)

HIGH, MEDIUM, INFO = "HIGH", "MEDIUM", "INFO"


def defang(text: str) -> str:
    """Make indicators safe to paste into a ticket or chat."""
    return (
        text.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


class LinkExtractor(HTMLParser):
    """Pull hrefs and visible text out of an HTML part."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for name, value in attrs:
            if name.lower() == "href" and value:
                self.hrefs.append(value.strip())

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.text.append(data.strip())


def domain_of(address: str) -> str:
    """Return the domain part of an address, lowercased."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().strip(">")


def first_address(header_value: str | None) -> tuple[str, str]:
    """Return (display_name, address) from a header like 'Bob <bob@x.com>'."""
    if not header_value:
        return "", ""
    parsed = getaddresses([header_value])
    if not parsed:
        return "", ""
    name, addr = parsed[0]
    return name.strip(), (addr or "").strip().lower()


def parse_auth_results(msg, notes: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Collect spf/dkim/dmarc verdicts from all Authentication-Results headers."""
    results: dict[str, list[str]] = {}
    for header in msg.get_all("Authentication-Results") or []:
        for mechanism, verdict in AUTH_RE.findall(header):
            results.setdefault(mechanism.lower(), []).append(verdict.lower())

    if not results:
        notes.append(
            (INFO, "No Authentication-Results header. Cannot verify SPF/DKIM/DMARC from this file alone.")
        )
        return results

    for mechanism, verdicts in results.items():
        if any(v in {"fail", "softfail", "temperror", "permerror"} for v in verdicts):
            notes.append((HIGH, f"{mechanism.upper()} did not pass: {', '.join(verdicts)}"))
        elif all(v == "none" for v in verdicts):
            notes.append((MEDIUM, f"{mechanism.upper()} not present — no signature to verify."))
        elif any(v == "pass" for v in verdicts):
            notes.append((INFO, f"{mechanism.upper()} passed."))
    return results


def parse_received(msg, notes: list[tuple[str, str]]) -> list[dict[str, str]]:
    """Walk the Received chain bottom-up (oldest hop first)."""
    hops = []
    for raw in reversed(msg.get_all("Received") or []):
        from_match = FROM_HOP_RE.search(raw)
        hops.append(
            {
                "from": from_match.group(1) if from_match else "?",
                "ips": ", ".join(dict.fromkeys(IP_RE.findall(raw))),
                "raw": " ".join(raw.split()),
            }
        )
    if len(hops) > 6:
        notes.append((MEDIUM, f"Long Received chain ({len(hops)} hops) — possible relay or forwarding."))
    return hops


def extract_urls(msg) -> list[str]:
    """Collect URLs from text and HTML parts, de-duplicated, order preserved."""
    found: list[str] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        cleaned = url.strip().rstrip(".,;:)]}\"'")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype not in {"text/plain", "text/html"}:
            continue
        try:
            body = part.get_content()
        except Exception:
            continue
        if ctype == "text/html":
            parser = LinkExtractor()
            try:
                parser.feed(body)
            except Exception:
                pass
            for href in parser.hrefs:
                add(href)
        for url in URL_RE.findall(body):
            add(url)
    return found


def extract_attachments(msg) -> list[dict[str, object]]:
    attachments = []
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            {
                "filename": filename,
                "content_type": part.get_content_type(),
                "size_bytes": len(payload),
                "double_extension": bool(re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png)\.(exe|scr|js|vbs|bat|lnk|iso|zip)$", filename, re.I)),
            }
        )
    return attachments


def analyze(path: str) -> dict:
    if path == "-":
        raw = sys.stdin.buffer.read()
    else:
        with open(path, "rb") as handle:
            raw = handle.read()

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    notes: list[tuple[str, str]] = []

    from_name, from_addr = first_address(msg.get("From"))
    reply_name, reply_addr = first_address(msg.get("Reply-To"))
    return_addr = (msg.get("Return-Path") or "").strip().strip("<>").lower()
    subject = str(msg.get("Subject") or "")
    message_id = str(msg.get("Message-ID") or "")
    from_domain = domain_of(from_addr)

    # --- header mismatch heuristics -------------------------------------
    if reply_addr and from_addr and domain_of(reply_addr) != from_domain:
        notes.append(
            (HIGH, f"Reply-To domain ({domain_of(reply_addr)}) differs from From domain ({from_domain}).")
        )
    if return_addr and from_addr and domain_of(return_addr) != from_domain:
        notes.append(
            (MEDIUM, f"Return-Path ({domain_of(return_addr)}) differs from From domain ({from_domain}). Normal for mailing lists — verify.")
        )
    if message_id and from_domain and "@" in message_id:
        msg_id_domain = message_id.strip("<>").split("@")[-1].strip().lower()
        if msg_id_domain and msg_id_domain != from_domain:
            notes.append(
                (MEDIUM, f"Message-ID domain ({msg_id_domain}) does not match From domain ({from_domain}).")
            )
    if from_name and "@" in from_name:
        notes.append((MEDIUM, "Display name contains an email address — common spoofing trick."))
    if from_name and " " in from_name and any(
        token in from_name.lower() for token in ("support", "security", "admin", "helpdesk", "billing", "payroll")
    ):
        notes.append((INFO, f"Display name impersonates a service function: '{from_name}'."))

    auth = parse_auth_results(msg, notes)
    hops = parse_received(msg, notes)
    urls = extract_urls(msg)
    attachments = extract_attachments(msg)

    for att in attachments:
        if att["double_extension"]:
            notes.append((HIGH, f"Attachment uses a double extension: {att['filename']}"))
    if any(att["content_type"] in {"application/zip", "application/x-msdownload"} for att in attachments):
        notes.append((MEDIUM, "Attachment is an archive or executable — never open outside a sandbox."))

    unique_hosts = sorted({urlparse(u).netloc.lower() for u in urls if urlparse(u).netloc})
    if len(unique_hosts) > 5:
        notes.append((INFO, f"{len(unique_hosts)} distinct link hosts — verify legitimacy before clicking."))

    # --- risk roll-up ----------------------------------------------------
    highs = sum(1 for level, _ in notes if level == HIGH)
    mediums = sum(1 for level, _ in notes if level == MEDIUM)
    risk = "HIGH" if highs >= 1 else "MEDIUM" if mediums >= 2 else "LOW"

    return {
        "verdict_hint": risk,
        "from": {"display_name": from_name, "address": from_addr, "domain": from_domain},
        "reply_to": reply_addr,
        "return_path": return_addr,
        "subject": subject,
        "message_id": message_id,
        "authentication": auth,
        "received_hops": hops,
        "urls": urls,
        "link_hosts": unique_hosts,
        "attachments": attachments,
        "findings": [{"severity": level, "detail": detail} for level, detail in notes],
        "counts": {"high": highs, "medium": mediums, "info": len(notes) - highs - mediums},
    }


def render(report: dict) -> str:
    out: list[str] = []
    rule = "=" * 68

    out.append(rule)
    out.append(f"  EMAIL ANALYSIS  —  verdict hint: {report['verdict_hint']}")
    out.append(rule)

    sender = report["from"]
    out.append(f"From        : {sender['display_name']} <{sender['address']}>")
    out.append(f"Reply-To    : {report['reply_to'] or '(none)'}")
    out.append(f"Return-Path : {report['return_path'] or '(none)'}")
    out.append(f"Subject     : {report['subject']}")
    out.append(f"Message-ID  : {report['message_id']}")
    out.append("")

    out.append("-- AUTHENTICATION " + "-" * 51)
    if report["authentication"]:
        for mechanism, verdicts in report["authentication"].items():
            out.append(f"  {mechanism.upper():<10} {', '.join(verdicts)}")
    else:
        out.append("  (no Authentication-Results header)")
    out.append("")

    out.append("-- RECEIVED CHAIN (oldest first) " + "-" * 36)
    for i, hop in enumerate(report["received_hops"], 1):
        out.append(f"  [{i}] from={hop['from']:<40} ip={hop['ips'] or '-'}")
    if not report["received_hops"]:
        out.append("  (no Received headers)")
    out.append("")

    out.append("-- LINKS (defanged) " + "-" * 49)
    for url in report["urls"] or ["(none)"]:
        out.append(f"  {defang(url)}")
    out.append("")

    out.append("-- ATTACHMENTS " + "-" * 53)
    if report["attachments"]:
        for att in report["attachments"]:
            out.append(
                f"  {att['filename']}  ({att['content_type']}, {att['size_bytes']} bytes)"
            )
    else:
        out.append("  (none)")
    out.append("")

    out.append("-- FINDINGS " + "-" * 56)
    for finding in report["findings"]:
        out.append(f"  [{finding['severity']:<6}] {finding['detail']}")
    out.append("")
    counts = report["counts"]
    out.append(
        f"Summary: {counts['high']} high, {counts['medium']} medium, {counts['info']} info"
    )
    out.append(rule)
    out.append("Verdict hint is a starting point, not a decision. Confirm in the mail")
    out.append("gateway and sandbox links from an isolated host.")
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze an .eml file for phishing indicators.")
    parser.add_argument("path", help="path to .eml file, or '-' for stdin")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args()

    try:
        report = analyze(args.path)
    except FileNotFoundError:
        print(f"error: no such file: {args.path}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - surface parse failures cleanly
        print(f"error: could not parse message: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
