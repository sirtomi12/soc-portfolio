# SOC Portfolio — Blue-Team Detection & Phishing Analysis

[![Tests](https://github.com/sirtomi12/soc-portfolio/actions/workflows/tests.yml/badge.svg)](https://github.com/sirtomi12/soc-portfolio/actions/workflows/tests.yml)

Hands-on blue-team work, starting with a Python tool for phishing email triage.

All samples are synthetic or intentionally public. No employer, client, or customer data is included.

## Start here

### Phishing `.eml` Analyzer — completed

A dependency-free Python tool that reads a suspicious `.eml` and prints the clues an analyst checks first:

- sender and reply-to headers,
- SPF, DKIM, and DMARC verdicts,
- the Received chain, oldest first,
- defanged URLs,
- any `X-Originating-IP` value, shown defanged,
- attachments, with SHA-256 hashes and dangerous double extensions flagged,
- header, authentication, brand-impersonation, link and attachment findings with a verdict hint,
- optional JSON output,
- bulk mode: a folder of `.eml` files to CSV or JSON.

- [Project README](projects/eml-triage/README.md)
- [Analyzer code](projects/eml-triage/analyze.py)
- [Tests](projects/eml-triage/test_analyze.py)
- [Study and explanation notes](projects/eml-triage/PROJECT_NOTES.md)

Run it from the repository root:

```bash
python3 projects/eml-triage/analyze.py samples/phish.example.eml
```

Run the tests:

```bash
python3 projects/eml-triage/test_analyze.py -v
```

## Playbooks and templates

- [Phishing triage playbook](playbooks/phishing-triage.md)
- [Writeup template](templates/writeup-template.md)

## Labs

- [Lab 01 — first-pass triage of a Microsoft 365 credential phish](labs/01-email-phishing/README.md)

## Status

| Project | Status |
|---|---|
| Phishing `.eml` analyzer | Completed; 19 tests passing |
| Sigma/KQL detection rules | Published; telemetry testing pending |
| Lab writeups | 1 completed |
| Wazuh + Sysmon detection lab | Planned / in progress |
| Detection tuning evaluation | Next |

Completed work and runnable tools are published here. Detection-rule drafts stay in my local notes until I have tested them and written the tuning notes.

## Approach

1. Start from behavior, not a tool name.
2. Use the cheapest telemetry that shows the behavior.
3. Run a rule in audit mode before enforcing anything.
4. Measure true positives, false positives, and misses.
5. Give every exception an owner and an expiry date.

## About

I am building a blue-team portfolio around phishing analysis and detection engineering. I use AI tools for scaffolding and review, but I only list work I can run, test, and explain.

## Contact

GitHub: [github.com/sirtomi12](https://github.com/sirtomi12)
