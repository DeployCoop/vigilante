# ARTEX autonomous pentest module

ARTEX is an LLM-driven autonomous penetration-testing platform with a MITM
recording proxy. Treat it as a weaponizable workload: it generates active
exploitation traffic from inside the cluster and captures HTTP traffic
(evidence may contain credentials).

## Permissions (V01)

- Launching a campaign requires the dedicated **`artex:run`** permission
  (owner/admin by default). It is deliberately **not** granted to
  `operator`, `viewer`, or `webhook` — `scans:run` no longer launches ARTEX.
- `approvalMode: "auto"` additionally requires **`artex:auto`** (owner/admin).
  Prefer `human-in-the-loop`.
- Syncing findings into the local cache (`?sync=1`) is a write and requires
  `artex:run`; reading findings requires `scans:read`.
- MCP `artex_start_campaign` remains confirm-gated, but stdio MCP has no
  identity: `confirm:true` is asserted by the LLM. Do not expose the MCP
  server to untrusted prompts. MCP read tools should return summary-only
  findings (engine `summarizeArtexFindings`); full evidence/`httpTraffic`
  must not be returned ungated.

## Scope rules (enforced in the engine, not just schemas)

- Target must be contained within the declared scope (host/subdomain,
  CIDR containment, or URL path prefix).
- Wildcards (`*`, `*.example.com`), `0.0.0.0/0`-class ranges (CIDR broader
  than /16), cloud metadata hosts (169.254.169.254, metadata.google.internal,
  100.100.100.200, fd00:ec2::254), and link-local ranges are rejected.
- Scope/deny lists are capped at 64 entries; approval mode and LLM
  provider/model are validated in the engine.
- Only pentest systems you are authorized to test. Scope enforcement here is
  a guardrail, not authorization.

## Network exposure

- Console (8787) is exposed via ingress at `artex.<domain>`.
- MITM proxy (8788) is **cluster-internal only**
  (`<release>-proxy.<namespace>.svc.cluster.local:8788`, a dedicated
  ClusterIP-only Service); it is not routed by ingress and is not exposed
  even if the console Service type is changed.
  Do not expose it externally.
- The chart ships a default-deny NetworkPolicy (same-namespace + DNS +
  non-private internet egress). Private/in-cluster targets and host LLM
  endpoints (e.g. Ollama on the host) need a narrow, reviewed egress rule.
  Verify your CNI enforces NetworkPolicy.
- The ARTEX image is pinned to the exact release tag `0.7.1` (R44/#74);
  pinning by digest remains a TODO once a verifiable upstream digest is
  confirmed.

## API URL / token

- `ARTEX_URL`/config URL must not contain embedded credentials, query, or
  fragment. Bearer tokens are refused over plaintext HTTP to non-loopback
  hosts, redirects are not followed, and upstream error bodies are not
  reflected to clients. Changing the configured ARTEX host sends the token
  to that host — only configure hosts you trust.

## Credentials & rotation (V16 residuals)

- Postgres password + runner token are generated (random) or reused from the
  existing `<release>-credentials` Secret; incomplete Secrets fail closed.
- Provided credentials that differ from the existing Secret are refused
  unless `options.allowCredentialRotation=true`, because Postgres only reads
  its password on first init: rotating the Secret without rotating the
  database password (or wiping the PVC) desyncs auth.
- Secrets pass through Helm values and therefore exist in Helm release
  history Secrets in-cluster. Restrict namespace Secret access accordingly;
  purge old release revisions after rotation (`helm history` / storage).
- There is no automated rotation path yet: rotate by updating the database
  password, then the Secret, then restarting ARTEX, then purging Helm
  release history.

## Install / uninstall honesty

- Install/uninstall/status resolve the named cluster's kube context and fail
  closed if it cannot be resolved — the ambient context never decides.
- Install uses `helm --wait --atomic`; uninstall propagates per-step
  failures, only deletes PVCs after confirmed release removal, refuses
  system namespaces, and verifies ARTEX pods/PVCs are gone before reporting
  success. An unreachable cluster reports status `Unknown`, not
  `Not Installed`.
- Local source builds (`options.sourceDir`) require the operator-only
  `options.allowLocalSourceBuild=true`; image-import failure aborts install
  instead of silently pulling `:latest`.

## Findings cache

- Cached findings (including evidence/`httpTraffic`) are stored `0600` in a
  `0700` directory, written atomically, and never overwritten by filtered,
  synthetic, or failed syncs. Stale cache is labelled stale in the API/UI.
