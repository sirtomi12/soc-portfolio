# eml-triage

A small Python tool for first-pass phishing email triage.

It reads a suspicious `.eml` and prints the clues an analyst checks first: headers, SPF/DKIM/DMARC results, the Received chain, URLs, and attachments.

**Status:** working; 19 tests passing. Uses only the Python standard library.

[![Tests](https://github.com/sirtomi12/soc-portfolio/actions/workflows/tests.yml/badge.svg)](https://github.com/sirtomi12/soc-portfolio/actions/workflows/tests.yml)

## What it prints

- From, To, Subject, Reply-To, and Return-Path
- Any `X-Originating-IP` / `X-Sender-IP` / `X-Source-IP` value, shown defanged
- SPF, DKIM, and DMARC verdicts from `Authentication-Results`
- The Received chain, oldest hop first
- URLs found in text and HTML parts, defanged for safe sharing
- Attachments, with a SHA-256 hash and a flag for dangerous double extensions
- Header-mismatch, authentication, link and attachment findings with a verdict hint
- Brand-impersonation findings when a known brand is in the display name but not in the From domain
- Optional JSON output for scripts and further processing
- Bulk mode: one summary row per `.eml` file, as CSV or JSON

## Run

From the repository root:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
```

JSON output:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml --json
```

Bulk mode for a folder:

```bash
python3 projects/eml-triage/analyze.py --dir samples/ --csv
python3 projects/eml-triage/analyze.py --dir samples/ --json
```

`--dir` defaults to CSV; use `--json` for a JSON array. Each row has:

```text
file, from, reply_to, spf, dkim, dmarc, verdict_hint, finding_count, attachment_count
```

If one file cannot be parsed, the tool reports it on stderr and continues with the rest. The exit code is 1 if any file failed.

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
  [HIGH  ] Display name mentions 'microsoft' but the From domain (micros0ft-support.com) is not a known microsoft domain — possible brand impersonation.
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

The suite runs in GitHub Actions on every push (Python 3.11 and 3.12).

The tests check authentication verdicts, the Received chain and its parsed hops, URL extraction and defanging, HTML link extraction, double-extension detection, attachment hashing, the JSON report, the mismatch findings, and that ordinary files are not flagged. The sample suite includes a benign message, a forwarded message where SPF fails while DKIM and DMARC pass, a message with no `Authentication-Results` header, and a benign message with a `.zip` attachment. Bulk CSV/JSON output and continuing after a bad file are covered too.

Brand impersonation is checked against a short mapping of brand names to their legitimate domains (`BRAND_DOMAINS`). A name like "Home Depot" with a From domain of `teckbe.com` is reported as HIGH; "Home Depot" from `homedepot.com` is not. The list is deliberately small and low-ambiguity (no brand that is a common first name), so it will miss brands it does not know and can be noisy if a brand sends through a third-party platform.

## How it works

1. `load_message` parses the raw `.eml` with Python's `email` parser (or stdin with `-`).
2. `get_auth_results` collects every SPF/DKIM/DMARC verdict from all `Authentication-Results` headers; `get_auth_verdicts` keeps the last value per mechanism for compatibility.
3. `get_received_chain` returns the `Received` headers oldest-first; `get_received_hops` also parses the sender and IPs.
4. `get_urls` walks text and HTML parts, including `<a href>` targets, and deduplicates them.
5. `get_attachments` walks the MIME parts and records names, content types, sizes, and SHA-256 hashes.
6. `is_double_extension` flags filenames with a dangerous final extension and more than one dot.
7. `get_findings` applies header, authentication, link and attachment heuristics; `get_verdict_hint` rolls them into LOW/MEDIUM/HIGH.
8. `build_report` turns the parsed data into a dictionary; `--json` prints it as JSON.
9. `summarize_report` reduces a report to one row; `run_bulk` walks a directory and writes CSV or JSON. `find_eml_files` only looks at `.eml` files directly inside the directory.

## False positives

Forwarded mail often fails SPF because the forwarding server is not in the original domain's SPF record. If DKIM and DMARC still pass, the tool reports the SPF/DKIM failure at MEDIUM with a note instead of treating it as HIGH. `samples/benign.example.eml` should stay LOW; `samples/forwarded-legit.example.eml` should stay at MEDIUM or below. The verdict hint is still advisory.

## Origin IP

When the message carries `X-Originating-IP` (or `X-Sender-IP` / `X-Source-IP`), the header block prints it defanged:

```text
Origin IP   : 103[.]234[.]236[.]83
```

The JSON report lists the raw value(s) under `originating_ips`. Treat it as a client-supplied claim and corroborate it against the Received chain — a sender can put anything in a header — so the tool reports it but does not add a finding or score it.

## Limitations

This is a triage aid, not a verdict.

- It reads the `Authentication-Results` header; it does not perform SPF, DKIM, or DMARC checks itself.
- It does not resolve or expand URLs.
- It does not execute attachments; it computes their SHA-256 hashes.
- Bulk mode is non-recursive and only reads `.eml` files in the directory.
- The findings are heuristics and the verdict hint is advisory, not a decision.
- The sample is synthetic. Real investigations should use gateway logs and a sandbox.

## Next steps

- Add URL expansion through a safe service
- Keep adding labelled samples for edge cases

## Ground rules

- Synthetic or intentionally public samples only.
- No employer or client data.
- Do not claim a feature is finished until it is tested.
