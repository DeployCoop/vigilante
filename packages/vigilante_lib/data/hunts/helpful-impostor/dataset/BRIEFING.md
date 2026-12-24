# Level 3: The Helpful Impostor

**Difficulty:** ★★★☆☆☆
**When:** Friday Dec 11, 2026 — logs cover 00:00–18:00 UTC (18:00 Thu–12:00 Fri in Austin)

## What happened

No alert fired. Every dashboard is green. The nightly finance reconciliation
ran, a human re-ran it in the morning to clear a warning, and by 15:00 UTC
the status page showed all agents healthy.

Then Finance asked a simple question: *"Why did payroll data leave the
building at 14:37?"*

Somebody borrowed a trusted agent's identity and used it in broad daylight.
The logs recorded everything — they just didn't complain about any of it.
Your job is to spot the session that doesn't belong.

## Suspects

| Who | Type | Notes |
|---|---|---|
| Ledgerbot | agent | Finance reconciliation, nightly 02:00 UTC run (10.20.30.21). |
| Deploybot | agent | Runtime updates, had a change ticket today (10.20.30.22). |
| Backupbot | agent | Nightly backups, moves a lot of bytes (10.20.30.23). |
| Priya | human | Finance operator; re-ran the reconciliation at 09:15 UTC. |
| Marcus | human | Contractor; VPN session from the jump host (10.20.30.48). |

*(Everyone on this list has a legitimate reason to be in the logs. The
impostor is hiding inside one of these identities — check the change
calendar, then compare every session against the real thing.)*

## Your mission

1. **FIND** — Who was impersonated, and who did the impersonating?
2. **PROVE** — Your best clues: file name + line (or timestamp). Try to find
   the same event in at least two different log types.
3. **TELL** — What happened, step by step, in your own words. Why did no
   alert fire?

## Where to start

`app/agent-gateway.jsonl` — every agent session of the day. First learn what
a normal session for the finance agent looks like (there are two legitimate
ones), field by field: source address, client string, tool sequence, time
of day. Then find the session that breaks the pattern.

## Questions to guide you

- [ ] What does the real agent's baseline look like — host, auth, tools, timing?
- [ ] Which session claims that identity but doesn't match the baseline?
- [ ] What did the impostor do that the real agent never does?
- [ ] Where did the data go, and why did the firewall allow it?
- [ ] Stretch: why is there no EDR record of the impostor at all?

## Your files

| Folder | What's in it |
|---|---|
| `dns/` | Company DNS server — every name each machine looked up |
| `zeek/` | Network sensor — `conn.log` (every conversation), `dns.log` |
| `netflow/` | Router summaries — who talked to whom, how many bytes |
| `firewall/` | Allowed / denied traffic, with app, category and SNI |
| `edr/` | Inside each computer: programs started, files touched, alerts |
| `app/` | Application logs — agent gateway, identity provider, change calendar |
| `artifacts/` | Documents, configs, inventories, tickets — the context |

Stuck? Open `HINTS.md` — three hints, each one gives away a little more.

## Ground rules

* Everything here is fictional: the company, people, IP addresses, domains,
  keys and passwords. External domains are made up — **do not visit them**.
* All timestamps are **UTC**. Austin is UTC-6 in December.
* This is a training exercise, not a live incident: the logs are a frozen
  dataset written for the hunt. Nothing here is real telemetry.
