# eml-triage

A small Python tool for first-pass phishing email triage.

It reads a suspicious `.eml` and prints the clues an analyst checks first: headers, SPF/DKIM/DMARC results, the Received chain, URLs, and attachments.

**Status:** working; 10 tests passing. Uses only the Python standard library.

## What it prints

- From, To, Subject, Reply-To, and Return-Path
- SPF, DKIM, and DMARC verdicts from `Authentication-Results`
- The Received chain, oldest hop first
- URLs found in text and HTML parts, defanged for safe sharing
- Attachments, with a SHA-256 hash and a flag for dangerous double extensions
- Header-mismatch, authentication, link and attachment findings with a verdict hint
- Optional JSON output for scripts and further processing

## Run

From the repository root:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
```

JSON output:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml --json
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
      sha256: e26cf1e145466d06c701aaa901fdc0995c1d452a12bffb401d6e463067edeb62

Findings:
  [HIGH  ] Reply-To domain (mailbox-verify.net) differs from From domain (micros0ft-support.com).
  [MEDIUM] Return-Path (spamrelay.ru) differs from From domain (micros0ft-support.com). Normal for mailing lists — verify.
  [MEDIUM] Message-ID domain (mailrelay.ru) does not match From domain (micros0ft-support.com).
  [INFO  ] Display name impersonates a service function: 'Microsoft 365 Security'.
  [HIGH  ] SPF did not pass: fail
  [MEDIUM] DKIM not present — no signature to verify.
  [HIGH  ] DMARC did not pass: fail
  [HIGH  ] Attachment uses a double extension: Secure_Message.pdf.exe

Verdict hint: HIGH
```

## Tests

```bash
python3 projects/eml-triage/test_analyze.py -v
```

The tests check authentication verdicts, the Received chain and its parsed hops, URL extraction and defanging, HTML link extraction, double-extension detection, attachment hashing, the JSON report, the mismatch findings, and that ordinary files are not flagged.

## How it works

1. `load_message` parses the raw `.eml` with Python's `email` parser (or stdin with `-`).
2. `get_auth_results` collects every SPF/DKIM/DMARC verdict from all `Authentication-Results` headers; `get_auth_verdicts` keeps the last value per mechanism for compatibility.
3. `get_received_chain` returns the `Received` headers oldest-first; `get_received_hops` also parses the sender and IPs.
4. `get_urls` walks text and HTML parts, including `<a href>` targets, and deduplicates them.
5. `get_attachments` walks the MIME parts and records names, content types, sizes, and SHA-256 hashes.
6. `is_double_extension` flags filenames with a dangerous final extension and more than one dot.
7. `get_findings` applies header, authentication, link and attachment heuristics; `get_verdict_hint` rolls them into LOW/MEDIUM/HIGH.
8. `build_report` turns the parsed data into a dictionary; `--json` prints it as JSON.

## Limitations

This is a triage aid, not a verdict.

- It reads the `Authentication-Results` header; it does not perform SPF, DKIM, or DMARC checks itself.
- It does not resolve or expand URLs.
- It does not execute attachments; it computes their SHA-256 hashes.
- The findings are heuristics and the verdict hint is advisory, not a decision.
- The sample is synthetic. Real investigations should use gateway logs and a sandbox.

## Next steps

- Add URL expansion through a safe service
- Test the parser against more labelled samples

## Ground rules

- Synthetic or intentionally public samples only.
- No employer or client data.
- Do not claim a feature is finished until it is tested.
