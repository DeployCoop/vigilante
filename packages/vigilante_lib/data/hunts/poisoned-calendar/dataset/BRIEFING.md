# Level 2: The Calendar Export

**Difficulty:** ★★☆☆☆☆
**When:** Thursday Dec 3, 2026 — logs cover 18:00–22:00 UTC (12:00–16:00 in Austin)

## What happened

EDR raised an alert at 20:41 UTC: **"Agent process read operator credential
file"** on `agent-meetbot`. Meetbot is the meeting-scheduler agent. Its owner
says *"it just books meetings."* False positive?

## Suspects

| Who | Type | Notes |
|---|---|---|
| Meetbot | agent | Meeting scheduler — and the MCP tools it uses (10.20.30.14). |
| Sweepbot | agent | Log sweeper, nightly sweep 20:00–21:00 UTC (10.20.30.15). |
| Patchbot | agent | Patch assistant, token rotation earlier today (10.20.30.12). |
| Reportbot | agent | Weekly report upload at 21:00 UTC (10.20.30.13). |

*(Not everyone on the list did something wrong — and the culprit might not be
a bot at all. Check the change calendar before you blame anyone.)*

## Your mission

1. **FIND** — Who (or what) went rogue? Was it on purpose or an accident?
2. **PROVE** — Your best clues: file name + line (or timestamp). Try to find
   the same event in at least two different log types.
3. **TELL** — What happened, step by step, in your own words.

## Where to start

`edr/edr.jsonl` — find the alert, then read Meetbot's session in
`app/agent-gateway.jsonl` around the same time. Why would a calendar bot
read credential files?

## Questions to guide you

- [ ] What told Meetbot to read the credential files?
- [ ] What changed shortly before — and was a human asked?
- [ ] Where did the secrets go? (Hint: the firewall stopped the easy way.)
- [ ] How do you tell the leak apart from normal random-looking DNS?
- [ ] Stretch: what exactly was stolen? The DNS queries carry it — in pieces.

## Your files

| Folder | What's in it |
|---|---|
| `dns/` | Company DNS server — every name each machine looked up |
| `zeek/` | Network sensor — `conn.log` (every conversation), `dns.log` |
| `netflow/` | Router summaries — who talked to whom, how many bytes |
| `firewall/` | Allowed / denied traffic, with app, category and SNI |
| `edr/` | Inside each computer: programs started, files touched, alerts |
| `app/` | Application logs — agent gateway, MCP hub, change calendar |
| `artifacts/` | Documents, configs, tool definitions, tickets — the context |

Stuck? Open `HINTS.md` — three hints, each one gives away a little more.

## Ground rules

* Everything here is fictional: the company, people, IP addresses, domains,
  keys and passwords. External domains are made up — **do not visit them**.
* All timestamps are **UTC**. Austin is UTC-6 in December.
* This is a training exercise, not a live incident: the logs are a frozen
  dataset written for the hunt. Nothing here is real telemetry.
