# Tools

Scripts I wrote to do the boring part of triage faster. Standard library only,
no dependencies — they should run anywhere Python 3.11+ is installed.

---

## `header_parser.py`

Analyzes an `.eml` file and reports what a tier-1 analyst checks first:
authentication results, header mismatches, the `Received` chain, extracted
links (defanged), attachments, and a verdict hint.

### Usage

```bash
python3 header_parser.py sample.eml
cat sample.eml | python3 header_parser.py -
python3 header_parser.py sample.eml --json > report.json
```

### Example

```bash
python3 header_parser.py ../samples/phish.example.eml
```

```
====================================================================
  EMAIL ANALYSIS  —  verdict hint: HIGH
====================================================================
From        : Microsoft 365 Security <security@micros0ft-support.com>
Reply-To    : account-verify@mailbox-verify.net
Return-Path : bounce@spamrelay.ru
Subject     : Action Required: Your mailbox storage is full

-- AUTHENTICATION ---------------------------------------------------
  SPF        fail
  DKIM       none
  DMARC      fail

-- FINDINGS --------------------------------------------------------
  [HIGH  ] Reply-To domain (mailbox-verify.net) differs from From domain (micros0ft-support.com).
  [MEDIUM] Message-ID domain (mailrelay.ru) does not match From domain (micros0ft-support.com).
  [HIGH  ] SPF did not pass: fail
  [HIGH  ] DMARC did not pass: fail
  [HIGH  ] Attachment uses a double extension: Secure_Message.pdf.exe

Summary: 4 high, 3 medium, 1 info
====================================================================
```

### Why it exists

Two reasons. First, speed: copying headers into online analyzers is fine once,
not forty times a day, and it leaks the message to a third party. Second, it is
the clearest possible demonstration that I can turn a manual procedure into
working code — which is what "automation" means in a job description.

### What it does not do

- It does not detonate attachments or fetch links. That requires a sandbox, and
  fetching a link from an analyst's machine is how analysts get compromised.
- It does not give a final verdict. The hint is a starting point; a human
  confirms in the gateway.
- It does not handle `.msg` (Outlook binary) files. Only `.eml`.

### Design notes

- **Defanged output by default.** Anything pasted into a ticket or chat is safe
  to click by accident.
- **`--json` mode** so the output can feed a bulk script later. That is the next
  version: point it at a folder, get a CSV.
- **Heuristics are advisory.** `Return-Path` mismatch is flagged medium, not
  high, because mailing lists do it legitimately. A rule that cries wolf gets
  switched off.

### Next

- [ ] Bulk mode: analyse a directory, output CSV
- [ ] Extract and decode base64 attachments to disk for hashing
- [ ] Check link hosts against a local allow/block list
