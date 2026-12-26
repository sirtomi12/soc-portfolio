#!/usr/bin/env python3
"""eml-triage: read an .eml and print first-pass triage fields."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser

HEADERS = ("From", "To", "Subject", "Reply-To", "Return-Path")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd",
    ".com", ".pif", ".jar", ".ps1", ".hta", ".lnk",
}


def load_message(path: str):
    """Parse a raw email file into a message object."""
    with open(path, "rb") as fh:
        return BytesParser(policy=policy.default).parse(fh)


def get_auth_verdicts(msg):
    """Return SPF/DKIM/DMARC verdicts from Authentication-Results."""
    results = {}
    for header in msg.get_all("Authentication-Results", []):
        for name, verdict in AUTH_RE.findall(header):
            results[name.lower()] = verdict.lower()
    return results


def show_headers(msg) -> None:
    for name in HEADERS:
        print(f"{name:12}: {msg.get(name, '(missing)')}")


def show_received_chain(msg) -> None:
    headers = get_received_chain(msg)
    print("\nReceived chain (oldest first):")
    if not headers:
        print("  (none)")
        return
    for index, header in enumerate(headers, start=1):
        print(f"  [{index}] {header}")


def get_received_chain(msg) -> list[str]:
    """Return the Received headers oldest-first, whitespace folded."""
    return [" ".join(header.split()) for header in reversed(msg.get_all("Received", []))]


def get_urls(msg) -> list[str]:
    urls: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        try:
            body = part.get_content()
        except Exception:
            continue
        for url in URL_RE.findall(body):
            cleaned = url.strip().rstrip(".,;:)]}\"'")
            if cleaned and cleaned not in urls:
                urls.append(cleaned)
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
    results = get_auth_verdicts(msg)
    print("\nAuthentication:")
    for name in ("spf", "dkim", "dmarc"):
        print(f"  {name.upper():5} {results.get(name, 'missing')}")


def build_report(msg, path: str) -> dict:
    """Return a JSON-serialisable report for the message."""
    auth = get_auth_verdicts(msg)
    headers = {}
    for name in HEADERS:
        value = msg.get(name)
        headers[name] = str(value) if value is not None else None
    return {
        "file": path,
        "headers": headers,
        "authentication": {
            name: auth.get(name, "missing") for name in ("spf", "dkim", "dmarc")
        },
        "received_chain": get_received_chain(msg),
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
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read an .eml and print first-pass phishing triage fields."
    )
    parser.add_argument("path", help="path to the .eml file")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args()

    try:
        msg = load_message(args.path)
    except FileNotFoundError:
        print(f"Error: file not found: {args.path}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: could not parse message: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(build_report(msg, args.path), indent=2))
        return 0

    print(f"File: {args.path}")
    show_headers(msg)
    show_received_chain(msg)
    show_auth_results(msg)
    show_urls(msg)
    show_attachments(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
