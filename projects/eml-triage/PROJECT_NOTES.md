# eml-triage — study and explanation notes

## One sentence

A small Python tool that reads a suspicious email file and prints the first clues a SOC analyst checks: headers, SPF/DKIM/DMARC, the Received chain, URLs, and attachments.

## What it is not

It is not a virus scanner or a final verdict. It is a triage aid. A human analyst still checks the gateway logs, expands URLs in a sandbox, and inspects attachments.

## The flow

1. Read the raw `.eml` with Python's standard `email` parser.
2. Print the main headers, plus any `X-Originating-IP` value defanged.
3. Read `Authentication-Results` and extract SPF, DKIM, and DMARC verdicts.
4. Print the `Received` chain oldest-first.
5. Walk the text and HTML parts and extract URLs.
6. Defang the URLs so they are safe to share.
7. Walk the MIME parts, list attachments, and compute their SHA-256 hashes.
8. Flag dangerous double extensions.
9. Run header, authentication, link, and attachment checks and produce findings.
10. Optionally return the whole report as JSON for scripts.
11. Optionally summarize every `.eml` in a directory as CSV or JSON.

## Key ideas

### SPF, DKIM, DMARC

- **SPF** checks whether the sending IP is allowed to send mail for the envelope domain.
- **DKIM** checks whether the message has a valid cryptographic signature.
- **DMARC** requires SPF or DKIM to pass in alignment with the visible From domain, and sets a policy.

In this sample:

```text
SPF   fail
DKIM  none
DMARC fail
```

That means the sender failed authentication. It is evidence, not proof by itself.

### Received chain

`Received` headers are added by mail servers as the message travels. The file stores them newest-first, so the tool reverses them to show the path oldest-first.

The sample shows three hops involving `192.0.2.19`, `198.51.100.23`, and `203.0.113.44`. Those are reserved example IPs, because the sample is synthetic.

### Defanging

A URL is defanged by changing `http` to `hxxp` and `.` to `[.]`. This stops the link from being clickable in a ticket, chat, or report.

Example:

```text
hxxp://micros0ft-support[.]com/owa/auth/verify?session=8842
```

### Double extensions

A filename like `Secure_Message.pdf.exe` tries to look like a PDF, but the real extension is `.exe`. On systems that hide known extensions, the user may only see `Secure_Message.pdf`. The tool flags filenames that end in a dangerous extension and contain more than one dot.

### Attachment hashes

The decoded attachment bytes are hashed with SHA-256. That gives a stable fingerprint I can look up in threat-intelligence tools without sending the whole message. It does not tell me whether the file is malicious by itself — it is an identifier, not a verdict.

### Findings and the verdict hint

The tool does not just print fields; it explains why they matter:

- Reply-To or Return-Path domain differs from the From domain
- Message-ID domain differs from the From domain
- display name contains an address or impersonates a service function
- display name names a known brand that the From domain does not match (brand impersonation)
- SPF/DKIM/DMARC did not pass or is missing
- long Received chain
- double-extension attachment, archive, or executable content type
- many distinct link hosts

Each finding has a severity. The verdict hint is HIGH if there is any high finding, MEDIUM if there are two or more medium findings, otherwise LOW. It is a triage hint, not a verdict.

### Bulk mode

`--dir` reads every `.eml` file directly inside a directory. Each message is reduced by `summarize_report` to one row:

```text
file, from, reply_to, spf, dkim, dmarc, verdict_hint, finding_count, attachment_count
```

CSV is the default; `--json` gives a JSON array instead. A file that cannot be parsed prints an error to stderr, is skipped, and makes the final exit code 1.

## Code map

| Function | Job |
|---|---|
| `load_message` | Parse the `.eml` file. |
| `get_auth_results` | Collect every auth verdict from all `Authentication-Results` headers. |
| `get_auth_verdicts` | Last verdict per mechanism (compatibility helper). |
| `first_address` / `domain_of` | Parse address headers and extract domains. |
| `find_brand_mismatch` | Detect a known brand in the display name whose domain doesn't match the From domain. |
| `get_originating_ips` | Return client-claimed origin IPs from `X-Originating-IP` style headers. |
| `show_headers` | Print the main headers. |
| `get_received_chain` | Return the Received headers oldest-first. |
| `get_received_hops` | Parse the sender and IPs from each hop. |
| `show_received_chain` | Print Received headers oldest-first. |
| `get_urls` | Extract URLs from text and HTML parts. |
| `defang` | Make a URL safe to share. |
| `show_urls` | Print the defanged URLs. |
| `get_attachments` | List attachment metadata and SHA-256 hashes. |
| `is_double_extension` | Flag a dangerous filename pattern. |
| `show_attachments` | Print attachments, hashes, and flags. |
| `get_findings` | Derive severity-tagged findings from the parsed message. |
| `get_verdict_hint` | Roll findings up into LOW/MEDIUM/HIGH. |
| `build_report` | Build a JSON-serialisable report. |
| `summarize_report` | Reduce a report to the bulk-mode row. |
| `find_eml_files` | Find `.eml` files in one directory. |
| `write_csv` | Write summary rows as CSV. |
| `run_bulk` | Analyze a directory and output CSV or JSON. |

## Why the design choices were made

- **Standard library only.** It runs anywhere without installing packages.
- **Read `Authentication-Results` instead of performing the checks.** The receiving mail server already performed them; the tool reports what the server recorded.
- **Show the Received chain oldest-first.** That matches the direction the email travelled and is easier to reason about.
- **Defang URLs in output.** Analysts copy output into tickets and chats.
- **Flag double extensions rather than blocking.** The tool informs the analyst; it does not take action.

## Limitations

- It trusts the `Authentication-Results` header provided by the mail server.
- It does not resolve or expand URLs.
- It does not open or detonate attachments.
- It does not execute attachments; it only hashes them.
- `get_auth_verdicts` keeps only the last verdict per mechanism; use `get_auth_results` when all values matter (findings and JSON do).
- Bulk mode is non-recursive and reads only `.eml` files in the directory.
- `X-Originating-IP` and similar headers are client-supplied and can be forged; the tool shows them but does not score them.
- Brand impersonation relies on a short hand-maintained brand list; it misses unknown brands and can false-positive when a brand sends from a third-party platform.
- Findings are heuristics; the verdict hint is advisory.
- The sample is synthetic.

## How to explain it in an interview

**30-second version:**

> I built a Python tool that parses a suspicious `.eml` and prints the clues an analyst checks first. It reads the headers (including any `X-Originating-IP`, defanged), collects SPF/DKIM/DMARC verdicts, walks the Received chain, extracts and defangs URLs, hashes attachments, flags double extensions, flags brand/domain mismatches, and surfaces header, authentication, link, and attachment findings with a verdict hint. The report can also be printed as JSON, or a folder of `.eml` files can be summarized to CSV/JSON. I wrote nineteen tests to make sure the behavior stays correct, including benign, forwarded, missing-auth, and archive-attachment messages to check for false positives. It is a triage aid, not a final verdict.

**Short demo:**

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
python3 projects/eml-triage/analyze.py samples/phish.example.eml --json
python3 projects/eml-triage/analyze.py --dir samples/ --csv
python3 projects/eml-triage/test_analyze.py -v
```

When you demo it, point at:

1. The From domain and Reply-To mismatch.
2. The SPF/DKIM/DMARC results.
3. One suspicious URL, defanged.
4. The `Secure_Message.pdf.exe` double-extension flag.
5. The attachment SHA-256 hash and the JSON report.
6. The bulk CSV summary.
7. The passing tests.

## Likely questions and answers

**Why not use a third-party email library?**

The standard library covers the parsing needs for this version. It keeps the tool dependency-free and easy to run anywhere.

**Why read Authentication-Results instead of checking SPF/DKIM/DMARC yourself?**

The receiving server performs those checks against the sender's DNS and records the result. Implementing SPF and DKIM from scratch would be unnecessary and error-prone for a triage helper.

**Why reverse the Received chain?**

The headers are added as the message travels, so the file order is newest-first. Reversing gives the analyst the path in chronological order.

**Why defang URLs?**

Analysts share findings in tickets and chats. Defanging prevents accidental clicks.

**What would you add next?**

Safe URL expansion and more labelled edge-case samples.

## Honest note

This project was developed in small steps with AI assistance for scaffolding and explanation. Every feature listed here was run against the sample, and the core flow is covered by the test suite. Before presenting it, be able to explain the flow and the limitations above.
