# Vigilante Core Security & Sidecar Specification

Vigilante is an AI-native cybersecurity orchestration, incident response, and CTF cyber range platform operating on `k3d` and native `k3s` Kubernetes runtimes across a Next.js Web Portal (`apps/web`), React Ink CLI/TUI (`apps/ink`), and stdio MCP server (`packages/vigilante_lib/src/mcp/server.js`).

## Core Invariants

### 1. Read-Only Ingest Sidecar Profile (`values.example/sidecar/`)
- `values.example/sidecar/values-sidecar.yaml` sets `profile: sidecar-readonly`, `global.readOnlyMode: true`, and `global.allowActiveContainment: false` for passive monitoring beside OPNsense, pfSense, Proxmox VE, TrueNAS, and SPAN mirror ports.
- Active mutation is disabled: `firewall.enabled: false`, `firewall.mutate: false`, `routing.enabled: false`, `routing.mutate: false`, `soar.autoContain: false`, and `soar.advisoryOnly: true`.
- Passive telemetry listeners stay enabled for syslog (`514/udp`, `514/tcp`, `6514/tcp`), NetFlow/IPFIX (`2055/udp`, `4739/udp`), and Suricata EVE JSON with `suricata.mode: passive-span` and `suricata.ipsInline: false`.

### 2. SSRF Guardrails (`packages/vigilante_lib/src/engine/ssrf.js`)
- `assertSafeOutboundTarget`, `safeFetch`, and `assertSafeScanTarget` validate DNS resolution, pin resolved addresses via `createPinnedLookup`, and reject redirects and oversized responses (`DEFAULT_MAX_RESPONSE_BYTES = 10 MiB`).
- `classifyIpRange` blocks cloud metadata and link-local ranges including `169.254.0.0/16`, `169.254.169.254`, `::ffff:169.254.0.0/112`, `::ffff:0:169.254.0.0/112`, and `fe80::/10`.
- Scan targets also reject `0.0.0.0/8`, `127.0.0.0/8`, `192.0.0.0/16`, `192.88.99.0/24`, `198.18.0.0/15`, `224.0.0.0/4`, and private/CGNAT ranges unless explicitly allowlisted by caller options.

### 3. Suricata `NetworkPolicy` Isolation
- `packages/vigilante_lib/src/modules/suricata/charts/suricata/templates/networkpolicy.yaml` enforces both `Ingress` and `Egress` policy types whenever `.Values.networkPolicy.enabled` is true.
- Default ingress is deny-all (`ingress: []`) unless `.Values.networkPolicy.allowIngressFrom` is explicitly configured.
- Egress permits DNS (`53/udp`, `53/tcp`) strictly to namespace `kube-system` and CIDR blocks from `.Values.networkPolicy.allowEgressCidrs` with explicit `except: [169.254.169.254/32]`.

### 4. `vigilante_lib` Subpath Import Boundary
- `packages/vigilante_lib/package.json` exposes explicit subpath exports: `./engine/*`, `./modules/*`, `./mcp/*`, `./utils/*`, and `./cli/*`.
- `apps/web` must import only explicit subpaths (for example `vigilante_lib/engine/authz.js`) and never import the root `vigilante_lib` barrel, preventing React Ink (`./ui/*`) dependencies from entering Next.js webpack bundles.
- Every `/api/*` route handler calls `authorizeRequest` (or `requirePermission`) using `apps/web/src/lib/authz.ts`.

## Worked Input/Output Examples

### Example 1: SSRF Metadata Block
**Input / Command:**
```bash
node -e "import('./packages/vigilante_lib/src/engine/ssrf.js').then(m => m.assertSafeOutboundTarget('http://169.254.169.254/latest/meta-data/'))"
```
**Expected Output:**
Exit code `1` with stderr error:
```text
Error: Blocked SSRF target: metadata hostname '169.254.169.254' is forbidden
```

### Example 2: Render Suricata NetworkPolicy & Verify Sidecar Safety
**Command:**
```bash
helm template suricata packages/vigilante_lib/src/modules/suricata/charts/suricata \
  --set networkPolicy.enabled=true \
  -s templates/networkpolicy.yaml
```
**Expected Output:**
Exit code `0`; rendered `networking.k8s.io/v1` `NetworkPolicy` contains `policyTypes: [Ingress, Egress]`, `ingress: []`, DNS egress limited to `kubernetes.io/metadata.name: kube-system` ports `53`, and `except: [169.254.169.254/32]` for configured egress CIDRs.

## Edge & Error Cases
- **Outbound HTTP redirect:** `safeFetch` throws `Blocked SSRF ...: outbound HTTP redirect (<status>) is not permitted` rather than following redirects to internal hosts.
- **Oversized response:** `readResponseWithLimit` aborts streams exceeding `10 MiB` (`DEFAULT_MAX_RESPONSE_BYTES`).
- **Root barrel import in `apps/web`:** Importing `'vigilante_lib'` directly pulls Ink terminal modules into webpack and fails the production build (`pnpm --filter @vigilante/web build`).
- **Synthetic scanner fallback:** Emulated engine outputs must include `synthetic: true` and `runner: 'none'`.

## Anti-Erosion & Module Boundaries
- **Single source of truth:** Canonical backend logic lives in `packages/vigilante_lib/src/{engine,modules,mcp,utils,cli}`; canonical TUI views live in `apps/ink/src/ui/`.
- **Web vs Core seam:** `apps/web` consumes only explicit `vigilante_lib/*` subpath exports; `middleware.ts` performs CSRF/presence checks while per-route handlers perform authoritative RBAC/ABAC via `decide()`.
- **Modularity threshold:** Keep core security and SSRF helpers modular and `<= 80 lines` per function; verify changes with `node tests/test-injection-sinks.js`, `node tests/test-traversal.js`, and `pnpm --filter @vigilante/web build`.
