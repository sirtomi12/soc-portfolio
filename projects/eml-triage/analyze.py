#!/usr/bin/env python3
"""eml-triage: read an .eml and print first-pass triage fields."""

from __future__ import annotations

import re
import sys
from email import policy
from email.parser import BytesParser

HEADERS = ("From", "To", "Subject", "Reply-To", "Return-Path")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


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
    headers = list(reversed(msg.get_all("Received", [])))
    print("\nReceived chain (oldest first):")
    if not headers:
        print("  (none)")
        return
    for index, header in enumerate(headers, start=1):
        print(f"  [{index}] {' '.join(header.split())}")




def show_auth_results(msg) -> None:
    results = get_auth_verdicts(msg)
    print("\nAuthentication:")
    for name in ("spf", "dkim", "dmarc"):
        print(f"  {name.upper():5} {results.get(name, 'missing')}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} FILE.eml")
        return 1

    path = sys.argv[1]
    msg = load_message(path)

    print(f"File: {path}")
    show_headers(msg)
    show_received_chain(msg)
    show_auth_results(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
