# eml-triage

A small Python tool for first-pass phishing email triage.

**Status:** starter — only the header display works. The detection logic is still to be built.

## Goal

Turn a suspicious `.eml` into a short report that answers:

- Who sent it, and where does a reply go?
- Did SPF, DKIM, and DMARC pass?
- Which Received hops did it travel through?
- What URLs are in the body, and what do they actually point to?
- Are there attachments, and do any use a dangerous double extension?

## Run

From the repository root:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
```

The tool uses only the Python standard library.

## Current output

It prints the main headers and the raw `Authentication-Results` header. The next step is to parse the authentication verdicts.

## Build plan

- [ ] Parse SPF, DKIM, and DMARC verdicts from `Authentication-Results`
- [ ] Print the Received chain oldest-first
- [ ] Extract URLs and defang them
- [ ] List attachments and flag double extensions
- [ ] Add a `--json` output mode
- [ ] Add tests for the parser

## Ground rules

- Synthetic or intentionally public samples only.
- No employer or client data.
- Do not claim a feature is finished until it is tested.
