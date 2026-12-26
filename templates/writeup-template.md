# Lab NN — <short descriptive title>

> Copy this file into `labs/NN-name/README.md` and fill it in.
> Every lab writeup must be **original**: my words, my reasoning, my screenshots.
> Never paste room answers, flags, or walkthrough text.

**Date:** YYYY-MM-DD
**Source:** <TryHackMe room / own lab / CTF — name only>
**Time spent:** <hh:mm>
**Verdict:** malicious / suspicious / benign / inconclusive

---

## 1. Scenario

Two or three sentences. What was presented, what was I asked to determine, and
what would a real analyst be looking at? No room copy-paste.

## 2. What I was given

| Artifact | Detail |
|---|---|
| Email / file | |
| Affected user(s) | |
| Telemetry available | |
| Tools used | |

## 3. Investigation

Walk through the reasoning in the order I actually did it, including the wrong
turns. The wrong turns are the most useful part for a reader — and for me in
six months.

### 3.1 First hypothesis

What did I think was happening after the first two minutes, and why?

### 3.2 Header analysis

| Field | Value | Suspicious? | Why |
|---|---|---|---|
| From | | | |
| Reply-To | | | |
| Return-Path | | | |
| Message-ID | | | |
| SPF / DKIM / DMARC | | | |
| Received hops | | | |

### 3.3 Links and attachments

| Indicator (defanged) | Finding | Verdict |
|---|---|---|
| | | |

### 3.4 What confirmed or killed the hypothesis

The single piece of evidence that decided it.

## 4. Verdict and evidence

State the verdict, then list the evidence for it. Separate **confirmed** facts
from **assumptions**.

## 5. Detection opportunity

How would I catch this automatically next time? Include the actual logic — a
Sigma rule, a KQL query, or a gateway condition — and where it would run.

## 6. Response actions

What I would do in a real environment, in order. Purge, block, reset, isolate,
check for forwarding rules.

## 7. What I got wrong

Honest list. Missed indicator, wrong assumption, tool I did not know how to use.

## 8. What I still don't understand

Specific questions. These become the next study session, and they are the most
valuable thing in the document.
