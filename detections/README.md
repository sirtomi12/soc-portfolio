# Detections

Detection logic I have written, with the reasoning behind it. Each rule lists
the behaviour it targets, the ATT&CK technique it maps to, its known false
positives, and how I would tune it.

| Rule | Type | ATT&CK | Level | What it catches |
|---|---|---|---|---|
| [`office_spawns_shell.yml`](sigma/office_spawns_shell.yml) | Sigma | T1566.001 → T1059 | high | Office document opening a shell (malicious macro / exploit chain) |
| [`inbox_forwarding_rule.yml`](sigma/inbox_forwarding_rule.yml) | Sigma | T1114.003 | high | Post-compromise mail forwarding rule created via PowerShell |
| [`phishing_clickthrough.kql`](kql/phishing_clickthrough.kql) | KQL | T1566.001 → T1204.001 | — | Inbound mail that failed SPF/DKIM/DMARC and was clicked by a user |

## How I approach writing a rule

1. **Start from behaviour, not from a tool.** Write down what the attacker does
   in plain English first. If I can't explain the behaviour without naming a
   product, I don't understand it well enough to detect it.
2. **Find the cheapest telemetry that shows it.** Process creation is cheap and
   everywhere. Network, memory, and cloud audit logs are richer but rarer.
3. **Write the rule in audit mode.** A rule that fires 400 times a day is not a
   detection, it's noise that trains analysts to ignore alerts.
4. **Measure it.** Count true positives, false positives, and misses over a real
   week. Record the numbers in the rule file.
5. **Add an expiry to every exception.** A permanent exception is a permanent
   blind spot that nobody remembers approving.

## Rules I will not write

- Rules that fire on a single brittle indicator (one IP, one hash). They die in
  a week and teach nothing.
- Rules I cannot explain to a non-technical manager in one sentence.
- Rules copied from a blog without running them against my own data.
