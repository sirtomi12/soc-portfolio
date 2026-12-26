# Playbook — Phishing Email Triage

**Scope:** a user-reported or gateway-flagged suspicious email.
**Goal:** a defensible verdict in under 20 minutes, with containment if needed.
**Owner:** tier-1 analyst. **Escalates to:** tier-2 if credentials were entered,
an attachment was opened, or the sender is an internal account.

---

## 0. Before you touch anything

- Work from the **original message** (`Report Message` add-in or `.eml` export),
  not a screenshot. Screenshots lose headers, and headers are the case.
- **Never** open an attachment or click a link outside the sandbox.
- Defang every indicator you write into a ticket (`hxxp://`, `example[.]com`).

## 1. Intake — establish the facts (2 min)

| Question | Why it matters |
|---|---|
| Who received it, and how many? | One user = targeted. Whole company = campaign. |
| Did anyone click, reply, or forward? | Determines urgency, not the verdict. |
| Is this the first report or a repeat? | Repeats mean the gateway rule is not working. |
| What did the user say they did? | Their answer is evidence, and often wrong. Trust but verify. |

Record the message ID and the recipient list before doing anything else.

## 2. Header and authentication analysis (5 min)

Run the message through `projects/eml-triage/analyze.py`, then confirm by hand:

- **SPF** — does the sending IP belong to the From domain? `fail`/`softfail` is
  a strong signal, but forwarding breaks SPF legitimately. Check the Received
  chain before calling it.
- **DKIM** — is there a valid signature, and does the signing domain match?
  `none` is suspicious for a real corporate sender, normal for a small one.
- **DMARC** — the alignment check that actually matters. `fail` with a From
  domain that doesn't match the envelope is the classic spoof.
- **Received chain** — read it bottom-up. The oldest hop is the real origin.
  Look for a mismatch between the claimed sender and the first external hop.
- **Mismatches** — `Reply-To` ≠ `From`, `Return-Path` ≠ `From`, `Message-ID`
  domain ≠ `From` domain. Any one is a lead; two together is a pattern.

**Do not stop at "SPF failed."** Legitimate mail fails SPF constantly. The
question is: *does the story in the headers hold together?*

## 3. Content and link analysis (5 min)

- Extract every URL, including ones hidden behind button text. Compare the
  **displayed text** with the **actual href** — that gap is the attack.
- Check the registrable domain, not the subdomain:
  `login.microsoft.com.secure-auth[.]xyz` is `secure-auth[.]xyz`.
- Look for brand impersonation via character substitution (`rn` → `m`,
  `0` → `o`, `l` → `I`), homoglyphs, and unusual TLDs.
- Check domain age if you have a source for it. A 4-day-old domain claiming to
  be a bank is the whole case.
- Note urgency, threat, authority, and reward language — not proof, but context
  for the writeup.

## 4. Attachment analysis (5 min)

- Filename, true extension, and magic bytes. A `.pdf` that starts with `MZ` is
  an executable.
- Double extensions (`.pdf.exe`), archives, `.iso`, `.lnk`, `.html` smugglers.
- If sandboxing is available, detonate. If not, do **not** open it — mark the
  case "attachment not detonated" and escalate.

## 5. Verdict

| Verdict | Criteria | Action |
|---|---|---|
| **Malicious** | Confirmed bad infrastructure or payload, or credential capture | Contain, purge, block, escalate |
| **Suspicious** | Strong indicators but no confirmation | Escalate for sandbox/detonation; warn the user |
| **Spam** | Unwanted but not hostile | Purge or tag; no incident |
| **Benign** | Legitimate, headers consistent, links resolve to the claimed brand | Close, tell the reporter why |

If you cannot reach a verdict, say so and escalate. A wrong "benign" is far more
expensive than an honest "I don't know yet."

## 6. Containment (only for malicious / confirmed suspicious)

1. **Purge** the message from all mailboxes using the message ID, not the subject.
2. **Block** the sender address and the URL/domain at the gateway.
3. **Reset** credentials and revoke sessions if the user entered them.
4. **Isolate** the endpoint if an attachment was opened.
5. **Check for forwarding rules** — attackers add them after compromise. They
   survive the mail purge and keep leaking.
6. **Search for other recipients** of the same message ID or subject pattern.

## 7. Close-out

- Ticket notes: verdict, evidence, actions, and what you could not determine.
- Indicators defanged in the ticket, raw in the blocklist.
- If the user was phished: one short, non-judgmental note about what to do next.
  Blame makes people stop reporting.
- If this got through the gateway, file the tuning request. That is the fix that
  prevents the next hundred tickets.

## 8. Time-box

20 minutes to a verdict. If you are still undecided at 20 minutes, escalate with
what you have. An analyst who is slow is an analyst whose queue backs up, and a
backed-up queue is how real incidents get lost.
