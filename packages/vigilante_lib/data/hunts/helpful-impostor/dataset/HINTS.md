# Hints — The Helpful Impostor

Three hints, each one gives away a little more. Try to solve it without
them first.

<details>
<summary>Hint 1 — Learn the baseline before you hunt the anomaly</summary>

The finance agent runs twice legitimately in `app/agent-gateway.jsonl`:
the 02:00 UTC nightly run and the 09:15 UTC manual re-run. Write down
everything those two sessions share — source address, client string,
session shape, the exact sequence of tools, and how long each step takes.
`artifacts/agent_registry.yaml` states the same baseline as policy. Now
list every other session that claims the same agent name and diff it
against your notes, field by field. One session will disagree with the
baseline in several fields at once. That disagreement is the impostor;
the fields that disagree are your evidence.
</details>

<details>
<summary>Hint 2 — The identity provider remembers how everyone proved who they are</summary>

`app/identity-provider.jsonl` records every authentication of the day,
including the method used. Group the entries by service account and
compare methods: the legitimate sessions all prove identity the same
way, and the registry says that is the only approved way for agent
service accounts. One successful authentication used a different,
older method that should have been retired. Note its source address,
then check `artifacts/asset_inventory.csv` — is that address a managed
machine at all? And check `app/change-calendar.jsonl`: was anybody
approved to be doing this at that hour?
</details>

<details>
<summary>Hint 3 — Follow the session to the exit</summary>

Take the impostor session from the gateway log and read its tool calls
in order. The first calls mimic the baseline; then comes a tool the
registry does not list for this agent at all. Read that call's result
carefully — it names exactly what was taken. Minutes later the same
source address resolves an external name (`dns/resolver_queries.log`)
and opens an outbound connection (`firewall/firewall.log`,
`zeek/conn.log`, `netflow/netflow.csv`): check the SNI, the category
the firewall assigned, and the byte count, and you will see why nothing
alerted. Finally, search `edr/edr.jsonl` for the impostor's address and
think about why it isn't there.
</details>
