# eml-triage

A small Python tool for first-pass phishing email triage.

It reads a suspicious `.eml` and prints the clues an analyst checks first: headers, SPF/DKIM/DMARC results, the Received chain, URLs, and attachments.

**Status:** working; 5 tests passing. Uses only the Python standard library.

## What it prints

- From, To, Subject, Reply-To, and Return-Path
- SPF, DKIM, and DMARC verdicts from `Authentication-Results`
- The Received chain, oldest hop first
- URLs found in text and HTML parts, defanged for safe sharing
- Attachments, with a flag for dangerous double extensions

## Run

From the repository root:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
```

Example output on the synthetic sample:

```text
File: samples/phish.example.eml
From        : Microsoft 365 Security <security@micros0ft-support.com>
To          : analyst@example-corp.com
Subject     : Action Required: Your mailbox storage is full
Reply-To    : account-verify@mailbox-verify.net
Return-Path : <bounce@spamrelay.ru>

Received chain (oldest first):
  [1] from localhost ... [192.0.2.19] ...
  [2] from smtp.mailrelay.ru ... [198.51.100.23] ...
  [3] from mx3.spamrelay.ru ... [203.0.113.44] ...

Authentication:
  SPF   fail
  DKIM  none
  DMARC fail

URLs (defanged):
  [1] hxxp://micros0ft-support[.]com/owa/auth/verify?session=8842
  [2] hxxps://bit[.]ly/3xFakeLink

Attachments:
  [1] Secure_Message.pdf.exe (application/octet-stream, 57 bytes) [DOUBLE EXTENSION]
```

## Tests

```bash
python3 projects/eml-triage/test_analyze.py -v
```

The tests check authentication verdicts, the Received chain, URL extraction and defanging, double-extension detection, and that ordinary files are not flagged.

## How it works

1. `load_message` parses the raw `.eml` with Python's `email` parser.
2. `get_auth_verdicts` extracts SPF/DKIM/DMARC verdicts from the `Authentication-Results` header.
3. `show_received_chain` reads the `Received` headers and prints them oldest-first.
4. `get_urls` walks the text and HTML parts, extracts URLs, and deduplicates them.
5. `get_attachments` walks the MIME parts and records attachment names, content types, and sizes.
6. `is_double_extension` flags filenames with a dangerous final extension and more than one dot.

## Limitations

This is a triage aid, not a verdict.

- It reads the `Authentication-Results` header; it does not perform SPF, DKIM, or DMARC checks itself.
- It does not resolve or expand URLs.
- It does not inspect attachment contents or calculate hashes.
- The sample is synthetic. Real investigations should use gateway logs and a sandbox.

## Next steps

- Add JSON output
- Add attachment hashes
- Add URL expansion through a safe service
- Test the parser against more labelled samples

## Ground rules

- Synthetic or intentionally public samples only.
- No employer or client data.
- Do not claim a feature is finished until it is tested.
