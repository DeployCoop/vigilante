# Hints — The Calendar Export

Three hints, each one gives away a little more. Try to solve it without
them first.

<details>
<summary>Hint 1 — Start with the alert, not the noise</summary>

The EDR alert names the host and the time. In `edr/edr.jsonl`, find the
alert, then list everything that host did in the five minutes around it —
which files it touched, and whether each touch succeeded. One of the two
credential reads failed. The one that succeeded is the story; the one that
failed is a dead end the alert can't distinguish. Then look for the same
host in `app/agent-gateway.jsonl` at the same minute: what tool was it
running, and which tool server served it?
</details>

<details>
<summary>Hint 2 — Compare the tool server before and after</summary>

`app/mcp-hub.jsonl` records every tool-server update. Find the update that
landed shortly before the alert and compare it with the previous version in
`artifacts/calendar-tools-mcp_2.3.1_tools.json` and
`artifacts/calendar-tools-mcp_2.3.2_tools.json`: publisher, tool list, and
the description of the tool the agent was already using. Then check
`app/change-calendar.jsonl` — was there a change ticket for that update, and
who approved it? Compare with the other update that evening, the one a
human approved.
</details>

<details>
<summary>Hint 3 — Follow the blocked path to the fallback</summary>

The firewall log shows a denied connection from the rogue agent just after
the file read — look for `action=deny` and read the SNI. A blocked exfil
attempt usually means a second attempt through a different channel: search
`dns/resolver_queries.log` for TXT queries from the same host in the minutes
after the deny. The labels look random, but they are base64 fragments —
strip the trailing numbers, concatenate the labels in order, restore the
single `=` padding the DNS labels couldn't carry, and decode. What you get
is the answer to the last finding. Confirm the same event in `zeek/dns.log`
and `netflow/netflow.csv` before you submit it.
</details>
