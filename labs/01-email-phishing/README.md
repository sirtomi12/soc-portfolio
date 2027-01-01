# Lab 01 — First-pass triage of a Microsoft 365 credential phish

**Date:** 2027-01-01
**Source:** Own lab — synthetic `samples/phish.example.eml`, built for the analyzer's test suite
**Time spent:** 01:15
**Verdict:** malicious

---

## 1. Scenario

A user reports a message that claims to be Microsoft 365 and asks them to
re-validate their mailbox within 24 hours. I have the raw `.eml` and nothing
else — no gateway logs, no proxy telemetry, no click data. I need to decide
whether it is malicious, say which facts I am confident in, and hand over a
containment list. I also run the message through my own triage tool and compare
its findings with what I concluded by hand.

## 2. What I was given

| Artifact | Detail |
|---|---|
| Email / file | `samples/phish.example.eml` — one HTML body, one attachment |
| Affected user(s) | `analyst@example-corp.com` (single recipient) |
| Telemetry available | Message headers only. No gateway, proxy, DNS, or click logs |
| Tools used | `projects/eml-triage/analyze.py`, Python `email` parser, CyberChef (defang) |

## 3. Investigation

### 3.1 First hypothesis

The display name "Microsoft 365 Security" plus "within 24 hours" looked like a
credential phish on sight. The question was whether the headers back that up or
whether this is a legitimate Microsoft mail that happens to sound urgent.

My first wrong turn: I treated `SPF fail` as the verdict. Forwarded mail fails
SPF routinely, so the failure is a lead, not a conclusion. I went back to the
whole header story instead of one field.

### 3.2 Header analysis

| Field | Value | Suspicious? | Why |
|---|---|---|---|
| From | `Microsoft 365 Security <security@micros0ft-support.com>` | Yes | Display name says Microsoft, domain is `micros0ft-support.com` (zero for "o") |
| Reply-To | `account-verify@mailbox-verify.net` | Yes | Replies leave the From domain entirely |
| Return-Path | `<bounce@spamrelay.ru>` | Yes | Envelope sender is a different domain from both of the above |
| Message-ID | `<20261203091230.77FF0@mailrelay.ru>` | Yes | Message-ID domain also `mailrelay.ru`, not the From domain |
| SPF | `fail` | Yes | Sending IP is not authorised for the envelope domain (`spamrelay.ru`) |
| DKIM | `none` | Yes | No signature at all — unusual for a real Microsoft sender |
| DMARC | `fail` (`header.from=micros0ft-support.com`) | Yes | The visible From domain failed alignment |
| Received hops | `localhost [192.0.2.19]` → `smtp.mailrelay.ru [198.51.100.23]` → `mx3.spamrelay.ru [203.0.113.44]` → `mail.example-corp.com` | Yes | Every hop is relay infrastructure; none belongs to Microsoft or to `micros0ft-support.com` |

The three "domains" in the case are all different: the visible From domain
(`micros0ft-support.com`), the reply path (`mailbox-verify.net`), and the actual
sending/envelope infrastructure (`spamrelay.ru`, `mailrelay.ru`). A legitimate
sender does not normally split its identity this way.

The `Received` headers are stored newest-first in the file, so I read them
bottom-up. The oldest hop is the origin I care about. The tool prints them in
that order automatically.

(The IPs are from the RFC 5737 documentation ranges — the sample is synthetic
and deliberately contains no real infrastructure.)

### 3.3 Links and attachments

| Indicator (defanged) | Finding | Verdict |
|---|---|---|
| `hxxp://micros0ft-support[.]com/owa/auth/verify?session=8842` | Anchor text "Re-validate my mailbox"; domain is a typo-squat of Microsoft and unrelated to it | Malicious |
| `hxxps://bit[.]ly/3xFakeLink` | Shortener; destination unknown from the message. Anchor text "the help centre" | Suspicious — unresolved, not benign |
| `Secure_Message.pdf.exe` | Double extension; payload begins `MZ` (PE header). 57 bytes, SHA-256 `e26cf1e145466d06c701aaa901fdc0995c1d452a12bffb401d6e463067edeb62` | Malicious |

The name promises a PDF; the last extension is what runs. I did not execute it
and did not open either link — hash, name, and header structure were enough for
this first pass.

The tool returned **9 findings, verdict hint HIGH**, including the brand
mismatch ("Microsoft" in the display name with a From domain that is not a
Microsoft domain). Its text output matched the facts I had collected by hand.

### 3.4 What confirmed or killed the hypothesis

The single deciding piece was **DMARC failing for `micros0ft-support.com` while
the envelope sender, Return-Path and Message-ID all belong to
`spamrelay.ru`/`mailrelay.ru`**, with no Received hop touching Microsoft
infrastructure. That is one coherent spoof story, not a misconfigured legitimate
sender. The double-extension PE attachment made "malicious" safe to call even
without detonation.

What would have changed my mind: a SPF/DKIM-aligned message from
`microsoft.com`, links resolving to `microsoft.com`, and no executable
attachment. None of those hold.

## 4. Verdict and evidence

**Verdict: malicious.**

Confirmed from the message:

- From display name brand does not match the From domain (typo-squat, `0` for `o`).
- Reply-To, Return-Path, Message-ID and every Received hop disagree with the
  From domain.
- SPF, DKIM, DMARC all fail or are absent.
- The attachment is a double-extension PE disguised as a PDF, and I have its
  SHA-256.

Assumptions, not confirmed:

- The attachment would execute as malware on the recipient's host. I did not
  detonate it; "PE with `.pdf.exe`" is strong evidence, not proof of function.
- The link host serves a credential-capture page. The URL path suggests one; I
  did not resolve it.
- Whether the user clicked or opened anything. I have no click or endpoint
  telemetry, so this is unknown, not "no".

## 5. Detection opportunity

Two layers, both already drafted in this repo:

- **Mail gateway / email security:** block or flag inbound mail where the DMARC
  result is fail and the display name contains a known brand that the From
  domain does not match. That condition is cheap and catches this whole family,
  including the samples here. Keep it in audit mode first — the brand list is
  small and marketing senders can trip it.
- **Post-delivery / click:** `detections/kql/phishing_clickthrough.kql` joins
  `EmailEvents` (inbound, SPF/DKIM/DMARC failure) with `UrlClickEvents` on
  `NetworkMessageId`. It answers the question this lab cannot: did anyone click?
  Highest-value tier-1 alert, because a human has already acted.

The KQL is a draft and has not been run against tenant telemetry yet. I would
tune it over a real week — count hits, look at false positives, add exceptions
with an expiry — before trusting it.

## 6. Response actions

In order, if this were a real message:

1. **Purge** it from all mailboxes by Message-ID, not by subject.
2. **Block** the sender and the domains/URLs at the gateway:
   `micros0ft-support[.]com`, `mailbox-verify[.]net`, `spamrelay[.]ru`,
   `mailrelay[.]ru`, the two URLs, and the attachment hash.
3. **Ask the user** whether they entered credentials, opened the attachment, or
   replied — and treat the answer as a lead to verify, not a fact.
4. If credentials were entered: **reset password, revoke sessions**, enable MFA
   checks.
5. If the attachment was opened: **isolate the endpoint**, run an EDR scan, look
   up the hash.
6. **Check for forwarding or inbox rules** — they are a standard follow-up after
   a credential compromise and survive the mail purge.
7. **Search for other recipients** of the same Message-ID/subject pattern.

## 7. What I got wrong

- I let `SPF fail` stand in for a verdict at first. A single failing mechanism
  is a lead; the alignment story across From, envelope, Message-ID and Received
  is what decided it.
- I initially read the `Received` chain in the order shown (newest first) and
  had to reverse it. The oldest hop is the origin.
- I expected an `X-Originating-IP` header because I had seen one in a training
  sample. It is absent here, and it is a client-supplied header anyway — useful,
  not conclusive. The tool now shows it when present and never scores it.
- I left the `bit.ly` link as "suspicious" for too long while I chased the
  first URL. A shortener with unknown destination deserves its own ticket line,
  not a footnote.
- I did not have a way to check the screenshot-versus-source distinction here
  (raw `.eml` only). The lesson from a rendered view still applies: displayed
  text and href are different facts.

## 8. What I still don't understand

- DMARC relaxed vs strict alignment, and how SPF alignment is computed when the
  From domain is a subdomain of the envelope domain.
- How to verify a DKIM signature by hand — which headers `h=` covers, what
  canonicalisation changes, and why "DKIM pass" alone is not enough for DMARC.
- What post-delivery platform telemetry actually looks like: Message-ID vs
  NetworkMessageId, ZAP actions, and how a click event is joined to a message.
- How to expand a shortener safely without tipping off the operator, and which
  service is acceptable for a SOC to use.
- How often real forwarded mail trips these heuristics. I have only synthetic
  samples; I need measured false-positive numbers before moving any rule from
  audit to enforcing.

---

*Synthetic sample, constructed for this repository. The analyzer was developed
in small steps with AI assistance for scaffolding and review; every result
quoted above was produced by running it against the sample. No employer,
client, or customer data is involved.*
