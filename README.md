# 🦇 Vigilante

**Vigilante** is a modern, modular terminal CLI application built with **React** and **Ink** designed to orchestrate local Kubernetes environments using **k3d**, automatically issue and trust local TLS certificates via **mkcert**, and dynamically deploy modular security and SOC packages like **OpenSearch SIEM** and **Wazuh XDR/SIEM** for network threat analysis.

> 🚨 **UNDER ACTIVE BREACH? READ THE EMERGENCY PLAYBOOK FIRST**:
> If you suspect or have confirmed an active network intrusion, go immediately to **[FIRSTRESPONSE.md](FIRSTRESPONSE.md)** for the step-by-step incident response checklist to contain the breach, preserve volatile evidence with GPG chain-of-custody, and document root-cause initial access.

## History

This project is a reimagining of [vigilant-octo-waffle](https://github.com/DeployCoop/vigilant-octo-waffle).  Much of the methodology for spinning up the k3d cluster was taken directly from the lessons we learned there.  However, this is not meant to be a straight migration from bash to javascript, I am focusing a bit more on the bits I actually use while leaving [vigilant-octo-waffle](https://github.com/DeployCoop/vigilant-octo-waffle) in tact so I can continue to use it to test any kubernetes scenario, while focusing vigilante more on incident response and sandboxing the toolset I use to gather and analyze data in that scenario.

---

## Asciinema demo

[![asciicast](https://asciinema.org/a/vG4odD90z9xHqw3a.svg)](https://asciinema.org/a/vG4odD90z9xHqw3a)

---

## 🌟 Features

- **🚨 Emergency Breach First Response Playbook**: Built-in operational guide ([`FIRSTRESPONSE.md`](FIRSTRESPONSE.md)) for rapid triage, evidence collection, and root-cause determination.
- **Ink Terminal UI & BattleStation**: Interactive React Ink dashboard, live streaming pod logs, interactive process trees, Braille sparklines, and half-block heatmaps.
- **Global Command Palette (`[:]` / `[/]`) & NavHub (`[Tab]`)**: 30 indexed commands and 25 operational actions accessible from any view.
- **Automated k3d Orchestration & Zero-Config TLS**: Spin up lightweight K3s clusters in Docker with Ingress port bindings (`80` / `443`), automated wildcard certificates (`*.vigilante.local`) via `mkcert`, and idempotent `/etc/hosts` synchronization (`hostr`).
- **12 Modular Security Packages**: Deploy and configure `vigil-soc`, `opensearch`, `wazuh`, `bloodhound` (CE + Neo4j), `falco` (eBPF), `suricata`, `zeek`, `zap`, `flamingo`, `kctf`, `openvas`, and `vigil-local`.
- **SOAR Active Containment Engine**: Sub-second programmatic zero-trust isolation (`isolatePod`), container freezing (`freezePod`), IP blocking (`blockIp`), and account quarantine (`quarantineAccount`).
- **Autonomous Agentic ReAct SOC Loop**: Tier-3 autonomous incident investigation, log correlation, hypothesis testing, and NIST SP 800-61 Rev. 2 post-mortem generation.
- **Autonomous Deception Mesh ("Canary Kube") & Cloud Honeytokens**: Deploy decoy ServiceAccounts, canary Secrets, decoy honeypots (SMB/SSH/Redis/MSSQL), and realistic cloud credentials (AWS STS, GitHub PAT, Slack webhooks, Kubeconfig) with in-process HTTP trap listeners.
- **SIGMA-to-SQL Detection Transpiler & Threat Hunter**: Transpiles open SIGMA YAML/JSON rules into ANSI SQL queries against historical telemetry in the Security Data Lake.
- **Autonomous Dynamic Red Team Agent**: BloodHound CE attack path traversal using BFS and multi-step adversary progression emulation with resilience scorecards.
- **In-Memory & Process Forensics Engine**: Linux `/proc/$PID/maps` live triage detecting RWX shellcode buffers, unlinked deleted binaries, fileless `memfd_create` executions, and `/tmp` shared library injections.
- **Supply Chain Security, SBOM & Container Attestation**: Generate standard CycloneDX v1.5 and SPDX v2.3 SBOMs, verify Cosign/Sigstore digital signatures and Rekor receipts, and evaluate package admission policies.
- **eBPF Syscall Observability & Socket Connection Matrix**: In-memory ring buffer, live socket connection matrix, and anomalous egress/lateral movement detection.
- **Terminal Braille Heatmaps & ANSI Canvas Visualizations**: 2x4 sub-pixel Unicode Braille sparklines (`\u2800`–`\u28FF`), colored half-block heatmaps (`▀`, `▄`), and color-coded MITRE ATT&CK coverage grids.
- **Multi-Cluster Defense Federation**: Ed25519 node identities, cryptographic threat record signing/verification, peer broadcast, and automated cross-cluster SOAR containment synchronization.
- **Autonomous Purple Team Arena**: Multi-agent adversarial simulations (Red Team adversary vs. Blue Team SOC) across 4 MITRE ATT&CK phases with MTTD/MTTR scorecards.
- **Self-Healing Auto-Remediator**: Automatically patch Kubernetes manifests and Dockerfiles to fix security audit findings, generating unified diffs and Git PR scripts.
- **Deep PCAP Forensic Extraction**: File carving (HTTP/SMB payloads with MD5/SHA256 hashes), TLS stream decryption (`SSLKEYLOGFILE`), TCP stream reconstruction, and ASCII flow ladders.
- **High-Throughput Security Data Lake**: In-process SQL analytics across normalized security events with zero dependencies via `node:sqlite` and official DuckDB dynamic adapter support.
- **Model Context Protocol (MCP) Server**: 78 callable tools and 16 resources exposing security telemetry, BPF-LSM policies, attack graphs, and containment actions directly to AI assistants (Claude, Antigravity, Cursor).
- **Kernel-Level eBPF LSM Policy Synthesizer**: Declarative YAML-to-C compilation of in-kernel Linux Security Module enforcement hooks (`bprm_check_security`, `file_open`, `socket_connect`).
- **Statistical C2 Beaconing & FFT Frequency Detector**: Discrete Fourier Transform (DFT) spectral peak concentration, inter-arrival time (IAT) analysis, jitter calculation, and DNS tunneling Shannon entropy detector.
- **Anti-Ransomware Canary Traps & Entropy Monitor**: Deploy decoy files with pre-calculated entropy baselines, detect AES-256 block encryption spikes ($\Delta H > 2.0$), and trigger sub-second container freeze & isolation.
- **Autonomous Multi-Agent Incident War Room**: 4-persona AI specialist consortium (Forensics, Threat Intel, SRE Blast Radius, Incident Commander) conducting structured consensus debate with quorum thresholds ($\ge 75\%$).
- **Local Offline Semantic CTI & Vector Threat Search**: Air-gapped 128-dimensional dense float vector embeddings and cosine similarity search across MITRE ATT&CK and Sigma rules with zero dependencies.
- **Cryptographic Merkle Ledger & Legal Chain-of-Custody**: Append-only SHA-256 hash chaining, Merkle tree root calculation, cryptographic inclusion proofs, tamper detection, and court-admissible affidavits.
- **Interactive Terminal Attack Graph & Blast-Radius Explorer**: Multi-tier directional attack graph federating Network, Kubernetes RBAC, and Identity topologies with BFS shortest path discovery to Crown Jewels.

---

## 📚 Technical Documentation Library

Complete technical manuals and architectural guides are available in the [`docs/`](docs/) directory:

| Document | Description |
| :--- | :--- |
| **[Architecture Manual](docs/ARCHITECTURE.md)** | Deep architectural breakdown: layers, data flows, evidence vault, reactive UI, and MCP server. |
| **[CLI Reference Manual](docs/CLI_REFERENCE.md)** | Exhaustive reference for all 37 CLI subcommands, flags, environment variables, and exit codes. |
| **[Security Modules Catalog](docs/MODULES_CATALOG.md)** | Full guide for all 12 security packages, ingress URLs, default credentials, and Helm values. |
| **[Engines Technical Reference](docs/ENGINES_REFERENCE.md)** | Deep technical specifications for all 32 security, SOAR, deception, posture, and forensic engines. |
| **[Model Context Protocol Catalog](docs/MCP_CATALOG.md)** | Complete reference for all 78 MCP tools, 16 resources, templates, and LLM configuration examples. |
| **[Contributor & Developer Guide](docs/DEVELOPMENT_AND_TESTING.md)** | Guide to running all 70 test suites (`pnpm test`), authoring React Ink views, and adding modules. |
| **[System Design Blueprint](design.md)** | High-level system design, sequence diagrams, and subsystem specifications. |
| **[Emergency Playbook](FIRSTRESPONSE.md)** | Step-by-step incident response playbook for active breaches. |


## 📋 Prerequisites

Vigilante automatically verifies your local environment before spinning up resources. Ensure the following tools are installed:

| Tool | Purpose | Install Command |
| :--- | :--- | :--- |
| **Docker** | Container Engine | [Docker Desktop / Engine](https://docs.docker.com/get-docker/) |
| **k3d** | Lightweight K3s in Docker | `curl -s https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh \| bash` |
| **mkcert** | Local Trusted CA & TLS | `brew install mkcert` or `apt install libnss3-tools && brew/apt install mkcert` |
| **kubectl** | Kubernetes CLI | `brew install kubectl` or [Kubernetes Docs](https://kubernetes.io/docs/tasks/tools/) |
| **Helm** | Kubernetes Package Manager | `curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 \| bash` |

---

## 🚀 Quick Start

### 1. Install & Link CLI
```bash
pnpm install
pnpm link --global
```

### 2. Provision Local Environment
```bash
# Interactive mode with package selector (auto-configures TLS, DNS, & k3d)
vigilante up

# Or with custom domain
vigilante up --domain dev.local
```

### 3. Local DNS & Host Resolution (`hostr`)
`/etc/hosts` is automatically updated during `vigilante up`. You can also manage it directly at any time:
```bash
# Sync domain mappings to /etc/hosts
vigilante hostr

# Check current resolution status
vigilante hostr --check

# Remove managed entries from /etc/hosts
vigilante hostr --remove
```

### 4. Access OpenSearch SIEM
Open your browser and navigate to:
```text
https://siem.vigilante.local
```
- **Username**: `admin`
- **Password**: generated at install and stored in `$XDG_CONFIG_HOME/vigilante/opensearch/admin-password` (0600) — it is never printed or committed. The security plugin is on, so authentication is required; the local TLS certificate is automatically trusted via the mkcert root CA.

### 5. Access Wazuh XDR/SIEM
Deploy the optional Wazuh module (it is not selected by default):
```bash
vigilante up -m wazuh
```
Open the dashboard:
```text
https://wazuh.vigilante.local
```
There are no default credentials. Before installing, set all three passwords in your values override (`$XDG_CONFIG_HOME/vigilante/values/wazuh/wazuh.yaml`):
- **Dashboard / indexer**: `admin` / `<your password>`
- **Dashboard service account** (internal): `kibanaserver` / `<your password>`
- **Wazuh API**: `wazuh-wui` / `<your password>` — install generates one and stores it at `$XDG_CONFIG_HOME/vigilante/wazuh/api-password` (0600) if you do not set it.

The indexer and dashboard passwords MUST match the bcrypt hashes in the chart's `files/internal_users.yml` — regenerate the hashes when you change a password (requires `htpasswd`, e.g. `apache2-utils`):
```bash
htpasswd -bnBC 12 "" '<new-password>' | cut -d: -f2
# Put the hash in files/internal_users.yml under the matching user
# (admin: / kibanaserver:), then set the same password in your override.
```
Until then the install fails loudly instead of deploying with a demo credential. Known residual: the dashboards service account (`kibanaserver`) still authenticates to the indexer with the upstream demo password until you rotate it via the securityadmin flow — rotating it also requires updating the dashboard's credential, so it is a separate operator step.

The chart runs one indexer, one manager, and one dashboard. Indexer heap defaults to 512Mi and memory mapping is disabled so a laptop k3d node does not need `vm.max_map_count`. Agent event and enrollment ports (`1514`, `1515`) and the manager API (`55000`) are available inside the cluster at `wazuh-manager.<namespace>.svc.cluster.local`. The first start pulls the Wazuh images and waits for the indexer before the dashboard is served.

---

## 🛠️ CLI Commands & Usage

```bash
$ vigilante [command] [options]

Commands:
  menu/hub    Central operations hub and interactive workflow dispatcher ([Tab])
  up          Provision k3d cluster, certificates, and deploy security modules
  down        Tear down k3d cluster and clean up resources
  status      Check status of prerequisites, cluster, certificates, and DNS
  modules     List available and installed security modules
  pods        Live monitor of Kubernetes pods with -A -o wide details
  nmap/scan   Network reconnaissance & data collection saved to XDG nmaps dir
  xml/netmap  Interactive XML network topology & port matrix visualizer
  threat-sim  Trigger network threat simulation batch against SIEM
  instances   List and inspect all k3d cluster instances and their directories
  hosts/hostr Sync or manage local domain mappings in /etc/hosts
  values      Inspect or export customizable Helm chart values.yaml files
  config      Inspect, initialize, or display $XDG_CONFIG_HOME/vigilante/config.yaml
  mcp         Launch Model Context Protocol (MCP) server over stdio for LLMs
  ai          Launch interactive AI Security Analyst (Ollama / Claude / GPT / Gemini)
  oob         Out-of-band management scanner (BMC, IPMI 2.0, Redfish, RAKP-2 dump)
  kctf        Google kCTF cyber range challenges manager
  openvas     Greenbone OpenVAS vulnerability scanning manager
  nasty       NastyMap 2.0 Cyber Attack Graph & Blast Radius Overlay
  battle      Cyber Defense Operations BattleStation (real-time telemetry & SOAR)
  audit       CI/CD Shift-Left Security Pipeline Gate & SARIF v2.1.0 generator
  fix         Self-Healing Auto-Remediator (auto-patch K8s manifests & Dockerfiles)
  canary      Autonomous Deception Mesh manager (list / deploy canary assets)
  purple      Autonomous Purple Team Arena (multi-agent adversarial simulation)
  query       High-Throughput Embedded Security Data Lake SQL query runner
  forensics   Deep PCAP Forensic Extraction & file carving dropzone browser
  cloudsec    Multi-Cloud Workload Identity & CSPM posture audit

Options:
  --domain, -d       Local top-level domain (Default: vigilante.local)
  --cluster-name, -c Cluster name (Default: vigilante-dev)
  --module, -m       Specific module(s) to install (comma-separated, Default: vigil-soc)
  --values, -f       Path to custom Helm values override file
  --values-dir       Path to directory with custom values files (Default: ./values)
  --ip               Target IP for hosts mapping (Default: 127.0.0.1)
  --remove           Remove managed entries from /etc/hosts (for hosts/hostr)
  --check            Check /etc/hosts status without modifying (for hosts/hostr)
  --non-interactive  Run without interactive prompts
  --skip-prereqs     Skip prerequisite verification
```

### Examples
```bash
# Check system and cluster health (including /etc/hosts status)
vigilante status

# Export editable starter values.yaml files to ./values/
vigilante values export

# Inspect active default and override values files
vigilante values

# Deploy using custom values overrides
vigilante up --values ./values/vigil-soc/opensearch.yaml

# Sync local DNS mappings for custom domain
vigilante hostr --domain custom.local

# Trigger sample network threat injection to test SIEM detection rules
vigilante threat-sim

# Destroy the cluster and clean up hosts
vigilante down
```

---

## 🎮 Globally Context-Sensitive Action Menu & Workflow

Vigilante features an adaptive, **context-sensitive bottom action bar** that updates dynamically depending on which pane and state you are actively in, preventing keyboard shortcut collisions (for instance, `[p]` triggers Ping when inspecting a host in the Visualizer, while taking you to the Live Pods monitor when in the Status Dashboard).

### 1. Canonical Operational Workflow
```
[1. UP] ➔ [2. Modules] ➔ [3. Status] ➔ [4. Pods] ➔ [5. Nmap] ➔ [6. Visualizer]
```
The menu automatically highlights your active stage (e.g. `[● 4. Pods]`) and indicates the next recommended step (e.g. `Next ➔ [n] Nmap (Scan)`).

### 2. Contextual Shortcuts per Screen

| Screen / Context | Keybindings | Description |
|---|---|---|
| **NavHub ([Tab])** | `[Tab]` Hub, `[↑/↓]` Select Action, `[Enter]` Dispatch, `[q]` Dismiss | Central operations hub & indexed 25-action dispatcher |
| **Command Palette** | `[:]` or `[/]` Open, `[↑/↓]` Browse, `[Enter]` Execute, `[Esc]` Close | Global fuzzy-find command palette indexing 30 operations |
| **BattleStation** | `[b]` Battle, `[i]` Isolate Pod, `[f]` Freeze Pod, `[r]` Refresh, `[q]` Hub | Cyber Defense Operations & real-time SOAR active containment |
| **Canary Deception**| `[y]` Canary, `[d]` Deploy Honeytoken, `[r]` Refresh Sensors, `[q]` Hub | Autonomous deception mesh, decoy SAs, and trip detectors |
| **Purple Team** | `[w]` Purple, `[s]` Start Wargame, `[e]` Export Scorecard, `[q]` Hub | Autonomous multi-agent Red vs. Blue adversarial arena |
| **Forensics** | `[z]` Forensics, `[c]` Carve Payload, `[t]` TCP Streams, `[q]` Hub | Deep PCAP file carving, TLS decryption, & flow ladders |
| **Lineage Tree** | `[e]` Lineage, `[a]` Anomaly Filter, `[r]` Refresh Tree, `[q]` Hub | Kernel-native eBPF process hierarchy & LOLBin detection |
| **CloudSec** | `[c]` CloudSec, `[i]` Audit Workload Identity, `[s]` Storage Audit, `[q]` Hub| Multi-Cloud IRSA / GCP Workload Identity / CSPM posture |
| **KSPM Posture** | `[k]` KSPM, `[s]` Scorecard, `[e]` Export Report, `[q]` Hub | Kubernetes Security Posture Management & PSS benchmarks |
| **Shift-Left Audit**| `[a]` Audit, `[s]` SARIF Export, `[f]` Fix Finding, `[q]` Hub | Manifest & Dockerfile static analysis & PR gatekeeper |
| **6. XML Visualizer** | `[p]` Ping, `[b]` Bench (`ab`), `[m]` MTR, `[h]` HTTP, `[d]` DNS, `[s]` Switch Scan, `[f]` Filter, `[x/v]` Raw XML, `[e]` Editor, `[c]` Copy, `[n]` Nmap, `[q]` Return | Host network diagnostics & XML topology exploration |
| **5. Nmap Scanner** | `[n]` Run Scan, `[i]` Custom CIDR/IP, `[t]` Target, `[p]` Profile, `[x]` ➔ XML Visualizer, `[v]` Pager, `[e]` Editor, `[c]` Copy, `[d]` Delete, `[q]` Dashboard | Network sweeps & target profiling |
| **4. Live Pods** | `[↑/↓]` Select Pod, `[d]` Describe, `[l]` Logs, `[s]` Shell, `[f]` Filter NS, `[r]` Refresh, `[n]` ➔ Nmap, `[x]` Visualizer, `[c]` Copy, `[q]` Dashboard | Kubernetes pod operations (`-A -o wide`) |
| **3. Status Dashboard** | `[p]` ➔ Pods (Live), `[n]` Nmap, `[x]` Visualizer, `[t]` Threat-Sim, `[m]` Modules, `[v]` Values, `[h]` Hostr, `[u]` Up, `[d]` Down, `[1-6]` Copy, `[q]` Quit | Global health, ingress endpoints & quick navigation |
| **2. Modules** | `[↑/↓]` Navigate, `[Space]` Toggle, `[Enter]` Apply, `[u]` ➔ Deploy (Up), `[s]` Status, `[v]` Values, `[q]` Back | Security package enablement & dependencies |
| **1. Up (Running)** | `[Esc/Ctrl+C]` Abort Task, `[Enter]` ➔ Next: Status Dashboard | Cluster creation, TLS provisioning & chart deployments |
| **Values** | `[↑/↓]` Select Chart, `[e/Enter]` Edit in `$EDITOR`, `[v]` View Pager, `[x]` Export Starters, `[u]` ➔ Deploy (Up), `[q]` Back | Helm value customization & overrides |
| **Threat-Sim** | `[↑/↓]` Select Scenario, `[Enter]` Run Scenario, `[a]` Run All, `[s]` Open SIEM UI, `[q]` Back | Adversary simulation & detection verification |

---

## 🎨 XDG Configuration & Theming (`config.yaml`)

First make sure you have set the PAGER and EDITOR environment variables, as both variables are respected when paging and editing. e.g.

```
export PAGER="bat --paging=always"
export EDITOR="/usr/bin/nvim"
```

Vigilante supports standard **XDG Base Directory** configurations at `$XDG_CONFIG_HOME/vigilante/` (defaulting to `~/.config/vigilante/`).

```
$XDG_CONFIG_HOME/vigilante/
├── config.yaml          # Global configuration, themes, custom colors, and CLI defaults
├── nmaps/               # Historical Nmap scan reports (.nmap, .xml)
└── values/              # Global Helm values overrides for all security packages
    ├── opensearch/
    │   ├── opensearch.yaml
    │   └── opensearch-dashboards.yaml
    └── vigil-soc/
        └── vigil.yaml
```

### 1. Theming & Color Customization
Vigilante comes with built-in color themes and supports fine-grained color customization in `config.yaml`:

- **Predefined Themes**: `default`, `cyberpunk`, `dracula`, `nord`, `matrix`, `monokai`.
- **Switch Theme on the Fly**:
  ```bash
  vigilante up --theme dracula
  vigilante pods --theme cyberpunk
  ```
- **Edit `$XDG_CONFIG_HOME/vigilante/config.yaml`**:
  ```yaml
  theme:
    name: "dracula" # default, cyberpunk, dracula, nord, matrix, monokai
    colors:
      primary: "magenta"
      secondary: "cyan"
      accent: "green"
      border: "magenta"
      header: "magenta"
      success: "green"
      warning: "yellow"
      error: "red"
      muted: "gray"

  defaults:
    domain: "vigilante.local"
    clusterName: "vigilante-dev"
    ip: "127.0.0.1"

  # Host Resolution (hostr) Settings
  # Controls automatic /etc/hosts management during cluster up/down.
  # Note: Even when disabled, manual 'vigilante hostr' or pressing [h] remains available.
  hostr:
    enabled: true         # Set to false to disable automatic /etc/hosts modifications
    autoSyncOnUp: true    # Automatically sync local domain mappings on 'vigilante up'
    autoCleanOnDown: true # Automatically clean up domain mappings on 'vigilante down'

  behavior:
    autoWatchPods: true
    podsPollIntervalMs: 2000
  ```

### 2. Inspect & Manage Config via CLI
```bash
# Print config path
vigilante config path

# View config summary and active theme
vigilante config

# Initialize default config and values directory
vigilante config init
```

---

## ⚙️ Customizing Helm Chart Values (`values.yaml`)

Vigilante allows you to customize the underlying Helm charts for each security module without modifying source code.

### 1. Values Override Hierarchy
When deploying charts, Vigilante checks for custom `values.yaml` files in the following priority order:
1. **Explicit CLI Flag**: `--values / -f <path>` or `--values-dir <dir>`
2. **Local Workspace**: `./values/<module>/<chart>.yaml` or `./config/values/...`
3. **Global XDG Directory**: `$XDG_CONFIG_HOME/vigilante/values/<module>/<chart>.yaml`
4. **Built-in Module Defaults**: `src/modules/<module>/values/<chart>.yaml`

### 2. Interactive Values Manager & `$EDITOR` Integration
Open the interactive values screen anytime by running `vigilante values` or pressing `[v]` from the main menu:
```bash
vigilante values
```
- **Chart Selector**: Navigate configurable charts using `[↑/↓]` or `[j/k]`.
- **Open in `$EDITOR`**: Hit `[e]` or `[Enter]` on any chart to immediately launch your environment's `$EDITOR` (or `$VISUAL`, defaulting to `nano`). If the override file does not exist yet, Vigilante automatically initializes it with clean starter defaults for you!
- **Edit `config.yaml`**: Press `[c]` to quickly edit `$XDG_CONFIG_HOME/vigilante/config.yaml` to change themes or defaults.
- **Export Local**: Press `[x]` to export starter templates into local `./values/`.
- **Export Global (XDG)**: Press `[g]` to export starter templates into `$XDG_CONFIG_HOME/vigilante/values/`.

### 3. Export Starter Values via CLI
Generate editable starter values files for all installed modules directly:
```bash
# Export to local workspace (./values/)
vigilante values export

# Export to global XDG directory (~/.config/vigilante/values/)
vigilante values export --values-dir ~/.config/vigilante/values
```
This generates:
- `opensearch/opensearch.yaml` (OpenSearch SIEM core cluster memory, CPU, replica settings)
- `opensearch/opensearch-dashboards.yaml` (OpenSearch Dashboards UI, ingress, resources)
- `wazuh/wazuh.yaml` (Wazuh indexer/manager/dashboard resources, ingress host, and lab credentials)
- `vigil-soc/vigil.yaml` (Vigil AI SOC: backend API, daemon orchestrator, LLM/agent workers, postgres, redis, ingress)

---

## 📡 Data Collection & Network Reconnaissance (Nmap)

Vigilante features a dedicated **Data Collection & Reconnaissance Pane** powered by **Nmap**. Scan individual host targets or map entire network subnets via CIDR notation (e.g. `10.0.1.0/24`, `192.168.1.0/24`, `10.42.0.0/16`), automatically archiving structured reports into `$XDG_CONFIG_HOME/vigilante/nmaps/`.

### 1. Interactive Nmap Console & Network Mapper
Launch the scanner anytime via `vigilante scan` / `vigilante nmap` or by pressing **`[n]`** from the main menu:

- **Scan Profiles**:
  - `🗺️  Network Ping Sweep / Host Discovery`: Discover all live hosts across a CIDR network block (`-sn -T4`)
  - `⚡ Network Sweep & Top Ports`: Sweep CIDR for live hosts and scan top 100 ports (`-T4 -F`)
  - `🔍 Network Service & Version Mapping`: Scan CIDR hosts for service versions on top 20 ports (`-sV -T4 --top-ports 20`)
  - `⚡ Quick Scan (Single Host)`: Fast audit of top 100 ports (`-T4 -F`)
  - `🔍 Service & Version Detection`: Banner grabbing and version fingerprinting (`-sV -T4`)
  - `🛡️  Vulnerability & Threat Audit`: Run CVE and security audit scripts (`-sV --script=vuln`)
  - `🌐 Full Port Scan`: Comprehensive 65,535 TCP port audit (`-p- -T4`)
- **Custom CIDR / Target Input (`[i]`)**: Type any custom CIDR (e.g. `10.0.1.0/24`, `192.168.1.0/24`) or IP address directly into the terminal with live interactive entry.
- **Smart Target & Subnet Cycling (`[t]`)**: Auto-detects local LAN interfaces, cluster pod CIDR (`10.42.0.0/16`), cluster service CIDR (`10.43.0.0/16`), Docker bridges, and deployed endpoints (`siem.vigilante.local`, `vigil.vigilante.local`).
- **Discovered Network Hosts Map**: Selecting any historical CIDR scan displays an active host breakdown with IP addresses, hostnames, and open ports.
- **System Pager Integration (`[v]` / `[Enter]`)**: Open any saved scan directly in `$PAGER` (`less -R`) with full search and scroll navigation.
- **Actions**:
  - `[n]`: Run new scan against selected target
  - `[i]`: Input custom CIDR or IP
  - `[t]`: Cycle detected targets and subnets
  - `[p]`: Cycle scan profiles
  - `[e]`: Open raw scan file in `$EDITOR`
  - `[c]`: Copy full scan output to system clipboard
  - `[d]`: Delete saved scan report

### 2. Output Storage
Every scan automatically saves both human-readable text and XML reports in your XDG directory:
```
$XDG_CONFIG_HOME/vigilante/nmaps/
├── nmap-10.0.1.0_24-1786886669150.nmap
├── nmap-10.0.1.0_24-1786886669150.xml
├── nmap-127.0.0.1-1786886384289.nmap
├── nmap-127.0.0.1-1786886384289.xml
├── nmap-siem.vigilante.local-1786886400000.nmap
└── nmap-siem.vigilante.local-1786886400000.xml
```

---

## 📊 Nmap XML Network Topology & Port Matrix Visualizer

Vigilante includes an interactive **XML Network Visualizer** that parses `.xml` scan reports from `$XDG_CONFIG_HOME/vigilante/nmaps/` into structured network topology cards and port matrices.

### 1. Launching the XML Visualizer
- From the main menu: Press **`[x]`** anytime.
- From the Data Collection pane: Highlight any scan and press **`[x]`**.
- From the CLI: `vigilante xml` or `vigilante visualizer`.

### 2. Features & Navigation
- **Network Overview**: Target network, scanner version, command line arguments, execution time, and live host counts (`🟢 Up / 🔴 Down`).
- **Interactive Host Tree (`[↑/↓]` or `[j/k]`)**:
  - Live vs. down host indicator.
  - Resolved IP addresses, PTR/user hostnames, MAC address, and hardware vendor.
  - OS detection accuracy and fingerprint matches (`Linux 5.15 - 6.5 (98% match)`).
- **Port & Service Matrix**:
  - Structured table with Port ID, Protocol (`tcp`/`udp`), State (`OPEN`/`CLOSED`), Service Name (`http`, `https`, `ipp`), Product & Software Version (`nginx 1.24.0`, `OpenSearch 2.11`), and CPEs.
- **Security & NSE Script Findings**:
  - Automatically highlights CVE vulnerability reports, SSL certificate details, and HTTP banners from `--script=vuln` or custom NSE scripts.
- **Individual Host Forensic Probes & Incident Response (IR)**:
  - **`[t]` Full IR Triage Bundle**: Executes parallel multi-vector forensic triage probes (`ping`, `mtr`, `dns`, `tls_certs`, `http_headers`, `arp_neighbors`, `benchmark`) and archives the complete evidence bundle into the evidence vault.
  - **`[p]` Ping (ICMP)**: Measure RTT latency, packet loss, and jitter (`ping -c 4`).
  - **`[b]` Bench (ab / ApacheBench)**: Benchmark HTTP response throughput and concurrency against discovered web ports.
  - **`[m]` MTR / Network Route Trace**: Trace latency and packet loss per hop across the network route.
  - **`[h]` HTTP Headers & TLS (curl -I)**: Inspect server headers, cookies, TLS versions, and redirect chains.
  - **`[c]` TLS Certificate Chain (OpenSSL)**: Extract full public certificates, issuer CAs, validity dates, SANs, and cipher suites with `openssl s_client -showcerts`.
  - **`[d]` DNS Lookup (dig)**: Perform forward (A/AAAA/CNAME/MX) and reverse PTR lookups.
  - **`[a]` Kernel ARP & Neighbor Cache**: Inspect kernel ARP cache (`ip neigh show`) to identify MAC addresses and detect potential ARP spoofing / MITM gateways.
- **Scan Cycling & Filtering**:
  - Press **`[s]`** or **`[Tab]`** to cycle through saved XML scans in `$XDG_CONFIG_HOME/vigilante/nmaps/`.
  - Press **`[f]`** to cycle filters: `All Hosts` | `🟢 Live Hosts` | `🔓 Open Ports` | `🛡️ Script / CVEs`.
  - Press **`[x]`** / **`[v]`** / **`[Enter]`** to view the raw XML in the system pager (`$PAGER`).
  - Press **`[e]`** to open the raw XML in `$EDITOR`.
  - Press **`[y]`** to export a clean JSON summary of the XML scan to your clipboard.

---

## 📁 Incident Response Evidence Vault (`net/host/data.ext`)

Vigilante automatically archives all forensic evidence, telemetry, and live triage data in a hierarchical network/host directory structure under `$XDG_CONFIG_HOME/vigilante/evidence/`:

```
$XDG_CONFIG_HOME/vigilante/evidence/
├── 10.0.1.0_24/                          # Network CIDR Block
│   ├── 10.0.1.1/                         # Gateway / Router
│   │   ├── ping.json
│   │   ├── mtr.txt
│   │   ├── http_headers.txt
│   │   └── arp_neighbors.json
│   └── 10.0.1.5/                         # Target / SIEM Host
│       ├── triage_summary.json           # Triage index with timestamps & artifact hashes
│       ├── ping.json                     # ICMP RTT statistics
│       ├── mtr.txt                       # MTR route hop latency & packet loss
│       ├── dns_records.json              # Forward DNS & reverse PTR records
│       ├── tls_certificates.pem         # Full X.509 certificate chain
│       ├── http_headers.txt              # Security headers & server tokens
│       ├── arp_neighbors.json            # Kernel ARP neighbor entries & MACs
│       └── benchmark.txt                 # HTTP latency & concurrency metrics
└── 127.0.0.0_8/
    └── 127.0.0.1/
        ├── triage_summary.json
        ├── ping.json
        └── tls_certificates.pem
```

---

## 🔏 GPG Cryptographic Signatures & Non-Repudiation

When responding to an active incident or preparing chain-of-custody forensic reports, Vigilante can automatically sign every file, diagnostic output, and scan with a designated GPG identity upon creation.

### Enabling GPG in `$XDG_CONFIG_HOME/vigilante/config.yaml`
```yaml
# GPG Digital Signature & Evidence Integrity
gpg:
  enabled: true                                      # Enable cryptographic signing
  keyId: "security-lead@vigilante.local"             # Key identity, email, or fingerprint
  autoSign: true                                     # Automatically sign files as they are written
  detached: true                                     # Create detached ASCII-armored signatures (.asc)
  gnupgHome: ""                                      # Optional custom GNUPGHOME directory
```

When enabled, every evidence file (`.json`, `.txt`, `.pem`, `.xml`, `.nmap`) automatically receives a cryptographic detached signature (`.asc`) created at the exact moment of acquisition:
- `evidence/10.0.1.0_24/10.0.1.5/mtr.txt` + `mtr.txt.asc`
- `evidence/10.0.1.0_24/10.0.1.5/ping.json` + `ping.json.asc`
- `evidence/10.0.1.0_24/10.0.1.5/tls_certificates.pem` + `tls_certificates.pem.asc`
- `evidence/10.0.1.0_24/10.0.1.5/triage_summary.json` + `triage_summary.json.asc`

The Visualizer automatically inspects and displays signature badges (`[🔏 GPG Signed]`) for verified artifacts.

---

## 📦 Multi-Instance k3d Orchestration & Instance Isolation

All files associated with a Vigilante k3d cluster instance live in an isolated directory structure inside `$XDG_CONFIG_HOME/.vigilante/instances/<instance_name>/`:

```
$XDG_CONFIG_HOME/.vigilante/instances/
├── vigilante-dev/                        # Default dev instance
│   ├── certs/                            # Local TLS wildcard certs (*.vigilante.local)
│   │   ├── vigilante.local.pem
│   │   └── vigilante.local-key.pem
│   ├── values/                           # Instance-specific Helm chart overrides
│   ├── logs/                             # Instance deployment & lifecycle logs
│   └── instance.json                     # Cluster metadata & deployed module state
└── soc-prod/                             # Custom named cluster instance
    ├── certs/                            # Isolated certs for *.soc-prod.local
    │   ├── soc-prod.local.pem
    │   └── soc-prod.local-key.pem
    ├── values/
    ├── logs/
    └── instance.json
```

### Running and Managing Multiple Instances

```bash
# Launch a named instance
$ vigilante up --cluster-name soc-prod --domain prod.local

# Launch an instance using the -i alias
$ vigilante up -i test-soc -d test.local

# List all known instances, directories, and live k3d cluster states
$ vigilante instances

# Inspect status of a specific instance
$ vigilante status -c soc-prod

# Live pod monitor for a specific instance
$ vigilante pods -c soc-prod

# Tear down a specific instance and clean up its resources
$ vigilante down -c soc-prod
```

---

## 🏢 Namespaced Module Deployments & Multi-Tenant Replication

Vigilante supports deploying sets of security packages into specific Kubernetes namespaces, and repeating deployments for multiple distinct namespaces on the same or different k3d cluster instances:

```bash
# Deploy OpenSearch & Vigil SOC into namespace 'tenant-alpha'
$ vigilante up -n tenant-alpha -m opensearch,vigil-soc

# Deploy another independent Vigil SOC stack into namespace 'tenant-beta'
$ vigilante up -n tenant-beta -m vigil-soc

# Deploy a threat simulation environment into namespace 'threat-lab'
$ vigilante up -n threat-lab -m opensearch

# Inspect status of packages in a specific namespace
$ vigilante status -n tenant-alpha

# Live pod monitor filtered to a specific namespace
$ vigilante pods -n tenant-alpha
```

### Namespace-Aware Values Overrides

When customizing Helm values, Vigilante prioritizes namespace-specific override files:
- `$XDG_CONFIG_HOME/.vigilante/instances/<cluster>/values/<namespace>/<module>/<chart>.yaml`
- `./values/<namespace>/<module>/<chart>.yaml`
- `$XDG_CONFIG_HOME/vigilante/values/<namespace>/<module>/<chart>.yaml`
- Defaulting smoothly to standard module values if no namespace override exists.

---

## ⚡ Modular Threat Simulation & Custom Playbooks (`vigilante threat-sim`)

Vigilante features a fully modular **Network Threat Simulation & Intrusion Emulation Engine** that allows security operators, red teams, and SOC engineers to test detection rules against realistic attack scenarios or execute user-written custom playbooks.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ ⚡ MODULAR NETWORK THREAT SIMULATOR  [Namespace: opensearch] 8 Scenarios Available│
├──────────────────────────────────────────────────────────────────────────────┤
│ Select an attack scenario to inject into OpenSearch SIEM (Use ↑/↓ and Enter): │
│                                                                              │
│ ❯ [1] Network Reconnaissance & Port Scan Sweep [MEDIUM] [T1595.001] [T1046] │
│     Simulates active network discovery and horizontal TCP SYN scanning       │
│   [2] High-Velocity SSH & RDP Credential Brute Force [HIGH] [T1110.001]      │
│     Simulates automated password spraying against management endpoints       │
│   [3] C2 DNS Tunneling & High-Entropy Data Exfiltration [CRITICAL] [T1071]  │
│     Simulates covert command-and-control and Base64 encoded TXT payloads     │
│   [4] Ransomware Infiltration & Lateral SMB Spread [CRITICAL] [T1021.002]    │
│     Simulates PsExec lateral spreading, vssadmin shadow deletion & locks     │
│   [5] Kubernetes Compromised Pod & Host Node Escape [CRITICAL] [T1611]       │
│     Simulates service account enumeration and container host-mount breakout  │
│   [6] Web Application Exploitation & Reverse Shell RCE [HIGH] [T1190]        │
│     Simulates JNDI Log4j injection payload spawning interactive /bin/bash    │
│   [7] ARP Gateway Poisoning & Man-In-The-Middle [HIGH] [T1557.002]           │
│     Simulates gratuitous ARP broadcast flooding claiming default gateway     │
│   [8] Custom Zero-Day Playbook [CRITICAL] ⭐ [CUSTOM] [T1190] [T1068]         │
│     User-authored custom YAML scenario from ~/.config/vigilante/playbooks/   │
├──────────────────────────────────────────────────────────────────────────────┤
│ [Enter] Run Selected  [a] Run All  [c] New Playbook  [e] Edit in $EDITOR      │
│ [n] Namespace  [/] Filter  [Tab] Operations Hub  [q] Return to Dashboard     │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 1. Built-in Attack Scenarios

| Scenario ID | Name & Description | Severity | MITRE ATT&CK Techniques |
| :--- | :--- | :--- | :--- |
| **`recon-sweep`** | **Network Reconnaissance & Port Scan Sweep**<br>Horizontal SYN scanning, stealth FIN/NULL scans, OS banner probing. | `MEDIUM` | `T1595.001`, `T1046` |
| **`credential-bruteforce`** | **High-Velocity SSH & RDP Credential Brute Force**<br>Password spraying and authentication failure bursts across root, admin, deploy. | `HIGH` | `T1110.001`, `T1110.003` |
| **`dns-tunneling-exfil`** | **C2 DNS Tunneling & Data Exfiltration**<br>High-entropy Base64 DNS queries, C2 beaconing, and TXT chunked exfiltration. | `CRITICAL` | `T1071.004`, `T1048.003` |
| **`ransomware-lateral`** | **Ransomware Infiltration & Lateral Movement**<br>SMB PsExec lateral movement, volume shadow copy destruction (`vssadmin`), mass file encryption (`.locked`). | `CRITICAL` | `T1021.002`, `T1490`, `T1486` |
| **`k8s-pod-escape`** | **Kubernetes Compromised Pod & Host Escape**<br>Stolen service account API enumeration, `/host` chroot mount traversal, and cryptominer spawning (`xmrig`). | `CRITICAL` | `T1611`, `T1609`, `T1613`, `T1496` |
| **`web-cve-rce`** | **Web Application Exploitation & Reverse Shell**<br>Log4j / JNDI injection payload delivery, spawning outbound interactive `/bin/bash` reverse shell. | `HIGH` | `T1190`, `T1059.004` |
| **`arp-poison-mitm`** | **ARP Gateway Poisoning & Man-In-The-Middle**<br>Gratuitous ARP broadcast flooding claiming ownership of gateway IP `10.0.0.1`. | `HIGH` | `T1557.002`, `T1040` |

### 2. Creating Custom User Playbooks (`.yaml` / `.json`)

You can author your own custom threat playbooks and place them in either:
- **Global User Directory**: `$XDG_CONFIG_HOME/vigilante/playbooks/<your-scenario>.yaml`
- **Local Workspace Directory**: `./playbooks/<your-scenario>.yaml`
- **Command-Line Path**: `--playbook /path/to/custom-playbook.yaml`

#### Custom Playbook YAML Specification
```yaml
# ~/.config/vigilante/playbooks/zero-day-sql-injection.yaml
id: zero-day-sql-injection
name: Zero-Day SQL Injection & Database Exfiltration
category: initial-access
severity: CRITICAL
author: Internal Threat Intel Team
description: Simulates an unauthenticated blind SQL injection on /api/v1/auth followed by database dump.
mitreTechniques:
  - id: T1190
    name: Exploit Public-Facing Application
    tactic: Initial Access
  - id: T1048
    name: Exfiltration Over Alternative Protocol
    tactic: Exfiltration
tags:
  - sqli
  - database
  - custom
events:
  - timestampOffsetSec: 0
    eventKind: alert
    eventCategory: network
    action: sql_injection_attempt
    severity: 9
    source:
      ip: "198.51.100.200"
      port: 51234
    destination:
      ip: "10.0.0.10"
      port: 443
    network:
      transport: tcp
      protocol: https
    http:
      request:
        method: POST
        body: "' OR 1=1 UNION SELECT null, username, password_hash FROM users--"
    threat:
      framework: "MITRE ATT&CK"
      technique:
        id: "T1190"
        name: "Exploit Public-Facing Application"
    message: "SQL injection pattern detected in authentication POST body from 198.51.100.200"
```

### 3. Running Threat Simulations via CLI
```bash
# Launch interactive Threat Simulation TUI
vigilante threat-sim
# or
vigilante threat

# List all available built-in and custom scenarios
vigilante playbooks
# or
vigilante threat-sim --list

# Execute a specific scenario against default OpenSearch namespace
vigilante threat-sim --scenario credential-bruteforce

# Execute against a specific target namespace
vigilante threat-sim -s dns-tunneling-exfil -n threat-lab

# Run a custom playbook file
vigilante threat-sim --playbook ./playbooks/zero-day-sql-injection.yaml

# Run ALL scenarios sequentially in a full attack campaign
vigilante threat-sim --all
```

---

## 🤖 Model Context Protocol (MCP) Server for LLMs

Vigilante includes a built-in **Model Context Protocol (MCP)** server built on `@modelcontextprotocol/sdk` (2024-11-05 standard specification) running over standard `stdio` transport. It enables AI assistants (such as **Claude Desktop**, **Antigravity**, **Cursor**, **Gemini**, and **ChatGPT**) to discover, query, and perform live incident response diagnostics across your local network and Kubernetes infrastructure.

```
┌─────────────────────────┐          JSON-RPC (stdio)          ┌────────────────────────────────────────┐
│  AI Assistant / LLM     │ ◄────────────────────────────────► │  🛡️  Vigilante MCP Server               │
│  (Claude, Cursor, AGY)  │                                    │  (src/mcp/server.js)                   │
└─────────────────────────┘                                    └───────────────────┬────────────────────┘
                                                                                   │
                 ┌─────────────────────────────────┬───────────────────────────────┴───────────────────────────────┐
                 ▼                                 ▼                                                               ▼
       🌐 Network & Topology             📁 Evidence Vault & GPG                                         ☸️ Kubernetes & Modules
  • vigilante://hosts               • vigilante://evidence                                          • vigilante://pods
  • vigilante://topology            • vigilante://evidence/{net}/{host}                             • vigilante://clusters
  • list_hosts / get_host_details   • list_evidence / verify_evidence_signature                     • vigilante://modules
  • run_nmap_scan                   • run_diagnostic / run_triage_capture                          • get_pods / get_pod_logs
```

### 1. Launching the MCP Server
```bash
# Via CLI command
vigilante mcp

# Or via pnpm script
pnpm mcp
```

### 2. LLM Client Configuration Examples

#### A. Claude Desktop (`claude_desktop_config.json`)
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "vigilante": {
      "command": "node",
      "args": ["/path/to/vigilante/bin/vigilante.js", "mcp"]
    }
  }
}
```

#### B. Antigravity / Cursor / VS Code (`settings.json`)
```json
{
  "mcpServers": {
    "vigilante": {
      "command": "vigilante",
      "args": ["mcp"]
    }
  }
}
```

---

### 3. Exposed MCP Resources

AI models can directly inspect real-time state and historical scan reports using standardized `vigilante://` resource URIs:

| Resource URI | Description | MIME Type |
| :--- | :--- | :--- |
| `vigilante://hosts` | Aggregated list of all discovered hosts with IP addresses, hostnames, open ports, OS fingerprint guesses, and MAC hardware vendors. | `application/json` |
| `vigilante://topology` | Hierarchical network topology map grouped by CIDR subnets with live host counts and service matrices. | `application/json` |
| `vigilante://evidence` | Incident Response Evidence Vault hierarchy (`net/host/data.ext`) with triage artifacts, sizes, timestamps, and signature status. | `application/json` |
| `vigilante://pods` | Real-time list of all Kubernetes pods across all namespaces matching `kubectl get pods -A -o wide`. | `application/json` |
| `vigilante://clusters` | All configured k3d cluster instances, directory paths, and deployed namespaces. | `application/json` |
| `vigilante://modules` | Security packages (OpenSearch SIEM, Vigil AI SOC) with their live ingress URLs and cluster DNS endpoints. | `application/json` |
| `vigilante://scans` | List of all saved raw XML and text Nmap scan reports in `$XDG_CONFIG_HOME/vigilante/nmaps/`. | `application/json` |
| `vigilante://config` | Active configuration settings, default domain, cluster name, hostr sync, and GPG signing identity. | `application/json` |
| `vigilante://threats` | List of all available built-in and custom attack simulation playbooks with MITRE techniques, severity, and event metadata. | `application/json` |

#### Parameterized Resource Templates

| Template URI | Description |
| :--- | :--- |
| `vigilante://hosts/{hostIp}` | Deep-dive profile for a specific host, including all open ports, version banners, OS matches, and NSE script outputs. |
| `vigilante://evidence/{network}/{hostIp}` | All forensic evidence artifacts captured for a specific host within a subnet. |
| `vigilante://evidence/{network}/{hostIp}/{filename}` | Raw text/PEM/JSON content of a specific forensic artifact file in the evidence vault. |
| `vigilante://scans/{filename}` | Raw text or XML content of a saved Nmap scan report. |

---

### 4. 54 Interactive Tools for LLMs

The MCP server provides **54 callable tools** and **16 resources** allowing AI assistants to actively inspect infrastructure, run vulnerability scans, execute active SOAR containment, query the security data lake, and deploy deception tokens.

> 📖 **Full Catalog & Schemas**: For complete argument schemas, types, and parameter tables, see **[`docs/MCP_CATALOG.md`](docs/MCP_CATALOG.md)**.

| Category | Tools Included | Capabilities |
| :--- | :--- | :--- |
| **Recon & Topology** | `list_hosts`, `get_host_dossier`, `query_topology`, `export_topology_svg`, `export_topology_html`, `run_nmap_scan`, `compare_scans` | Query discovered hosts, inspect port matrices, and export NastyMap attack graphs. |
| **Diagnostics & Evidence** | `run_diagnostic`, `list_evidence`, `verify_signature`, `list_carved_files` | Execute live probes (`ping`, `mtr`, `dns`, `tls`, `http`, `arp`), browse evidence vaults, and verify GPG signatures. |
| **Cluster & Pods** | `get_cluster_status`, `list_pods`, `get_pod_logs`, `describe_pod`, `list_instances`, `create_cluster`, `delete_cluster` | Live Kubernetes workload monitoring, cluster lifecycle, and pod diagnostics. |
| **Modules & Values** | `list_modules`, `install_module`, `uninstall_module`, `get_module_values`, `update_config` | Dynamically deploy and manage any of the 12 security modules with custom values. |
| **Threat Simulation** | `list_threat_playbooks`, `execute_threat_playbook`, `generate_traffic` | Inject simulated cyber attacks and synthetic traffic into SIEM pipelines. |
| **Vulnerability Scanners**| `run_nuclei_scan`, `run_trivy_scan`, `run_kubeaudit_scan`, `run_netexec_scan`, `run_zap_scan`, `run_openvas_scan` | Multi-engine CVE scanning across container images, manifests, and web apps. |
| **SOAR Active Containment**| `isolate_pod`, `freeze_pod`, `block_ip`, `quarantine_account`, `list_containments`, `release_containment` | Sub-second zero-trust network quarantine, container freezing (`SIGSTOP`), and IP blocking. |
| **SOC & Intelligence** | `run_agent_soc_investigation`, `sync_threat_intel`, `generate_mitre_report` | Autonomous ReAct investigation loops, Feodo/URLhaus CTI sync, and ATT&CK matrix generation. |
| **Posture & Shift-Left** | `audit_kspm_posture`, `run_pipeline_audit` | In-cluster PSS benchmarking and CI/CD pre-commit scanning with SARIF v2.1.0 output. |
| **kCTF & OOB Management**| `list_kctf_challenges`, `deploy_kctf_challenge`, `delete_kctf_challenge`, `run_oob_scan`, `dump_rakp2_hashes` | Google kCTF challenge deployment and BMC/IPMI RAKP-2 hash dumping. |
| **Next-Gen Autonomous** | `list_canary_tokens`, `deploy_canary_asset`, `run_purple_simulation`, `auto_remediate_finding`, `query_security_datalake`, `audit_cloud_security` | Canary honeytokens, Red vs. Blue wargames, auto-patching, embedded SQL data lake, and CSPM. |

---

### 5. Example LLM Prompt Scenarios

Once connected, your AI assistant can execute multi-step analysis and incident response workflows autonomously:

- *"What hosts are currently running HTTP services on subnet 10.0.1.0/24?"* ➔ The LLM invokes `list_hosts({ subnet: "10.0.1.0/24", service: "http" })`.
- *"Perform a forensic triage on rogue host 10.0.1.15 and verify the cryptographic signature of the evidence."* ➔ The LLM calls `run_triage_capture({ network: "10.0.1.0/24", host: "10.0.1.15" })` followed by `verify_evidence_signature({ filePath: "..." })`.
- *"Why is the OpenSearch pod crashing in namespace tenant-alpha?"* ➔ The LLM calls `get_pods({ namespace: "tenant-alpha" })` followed by `get_pod_logs({ podName: "opensearch-0", namespace: "tenant-alpha", tailLines: 50 })`.

---

## 🧠 Interactive AI Security & Forensics Analyst (`vigilante ai`)

Vigilante features a dedicated, interactive terminal console (`LLMView.js`) that allows security operators to query, analyze, and correlate telemetry directly with Large Language Models.

**Ollama is a first-class citizen working first and foremost out-of-the-box**, enabling completely offline, private analysis with local models (`llama3.2`, `mistral`, `deepseek-r1`, `qwen2.5-coder`), alongside seamless cloud support for **Anthropic (Claude)**, **OpenAI (ChatGPT)**, and **Google (Gemini)**.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 🤖 AI SECURITY & FORENSICS ANALYST  [Provider: OLLAMA | Model: llama3.2] 🟢 Ollama Local│
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 💡 Welcome to Vigilante AI Analyst — Multi-Provider Security & Forensics Intelligence  │
│                                                                                        │
│ 👤 Analyst Query: [1] Recon & Open Ports Summary                                       │
│ 🛡️ Vigilante AI (ollama/llama3.2) [10:45:12 PM]:                                      │
│                                                                                        │
│ ### Network Reconnaissance & Attack Surface Assessment                                │
│ Based on live Nmap scans across `10.0.1.0/24`:                                         │
│ • Host `10.0.1.5` (siem.vigilante.local) exposes:                                      │
│   - Port `9200/tcp` (OpenSearch REST API) -> [MEDIUM RISK: Unauthenticated Ingress]   │
│   - Port `5601/tcp` (OpenSearch Dashboards) -> [LOW RISK: HTTPS TLS Enabled]           │
│ • Host `10.0.1.1` (Gateway Router):                                                    │
│   - ARP cache indicates MAC `52:54:00:12:34:56` with consistent RTT (0.42ms).          │
│                                                                                        │
│ 🛡️ Recommended Hardening:                                                             │
│ 1. Restrict TCP 9200 to cluster-internal pod network via NetworkPolicy.                │
│ 2. Audit TLS certificate expiration on 5601 using `vigilante xml` or MCP probes.      │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 💬 [i/Space to type] Ask the AI analyst or press [1-5] for quick presets...            │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ [1] Recon  [2] CVEs  [3] Triage  [4] Pods  [5] Threats  │ [p] Provider  [m] Model  [c] │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 1. Launching the AI Analyst
```bash
# Launch interactive AI Analyst console
vigilante ai
# or
vigilante ask
# or
pnpm ai
```
- Or from any dashboard / Hub menu: Press **`[a]`**.
- From the Central Operations Hub: Press **`[Tab]`** ➔ select `[a] AI Security & Forensics Analyst`.

### 2. Instant AI Provider Switching (`[p]`)
Press **`[p]`** at any time in the console to open the **Provider Selector Modal** and seamlessly switch between 7 supported AI inference engines:

| Provider | Type | Supported Models | Environment Variable / Config |
| :--- | :--- | :--- | :--- |
| **🟢 Ollama** | Local & Offline | `llama3.2`, `llama3.3`, `mistral`, `deepseek-r1`, `qwen2.5-coder`, `phi3` | Auto-detects local daemon (`http://localhost:11434` or `$OLLAMA_HOST`) |
| **☁️ Anthropic** | Cloud | `claude-3-5-sonnet-20241022`, `claude-3-5-haiku-20241022`, `claude-3-7-sonnet`, `claude-3-opus-20240229` | `$ANTHROPIC_API_KEY` |
| **☁️ OpenAI** | Cloud | `gpt-4o`, `gpt-4o-mini`, `o3-mini`, `o1`, `gpt-4-turbo` | `$OPENAI_API_KEY` |
| **☁️ Google Gemini** | Cloud | `gemini-2.0-flash`, `gemini-1.5-pro`, `gemini-1.5-flash`, `gemini-2.0-pro-exp` | `$GEMINI_API_KEY` or `$GOOGLE_API_KEY` |
| **☁️ DeepSeek** | Cloud | `deepseek-chat`, `deepseek-reasoner` (R1) | `$DEEPSEEK_API_KEY` |
| **⚡ Groq** | Fast Cloud | `llama-3.3-70b-versatile`, `deepseek-r1-distill-llama-70b`, `llama-3.1-8b-instant` | `$GROQ_API_KEY` |
| **🌐 OpenRouter** | Multi-Model Gateway | `anthropic/claude-3.5-sonnet`, `openai/gpt-4o`, `deepseek/deepseek-r1` | `$OPENROUTER_API_KEY` |

- **Live Status & Key Verification**: The modal inspects whether your API keys are actively configured in environment variables or `config.yaml`, marking them with green badges (`✔ Ready`) or warnings (`⚠️ Missing Key`).
- **Model Selector Modal (`[m]`)**: Press **`[m]`** to dynamically pick a specific model tailored to your active provider (including all local Ollama models with their on-disk sizes).

### 3. Quick Forensic Presets (`[1-5]`)
Trigger deep automated analysis with single-key shortcuts:

| Shortcut | Preset Name | Purpose |
| :--- | :--- | :--- |
| `[1]` / `[r]` | **Recon & Open Ports** | Analyze all discovered network hosts, open ports, and services; highlight critical attack surfaces and unusual port exposures. |
| `[2]` / `[v]` | **Vulnerability & CVEs** | Audit service software versions and Nmap CVE script findings (`--script=vuln`); identify high-severity exploits and generate remediation steps. |
| `[3]` / `[e]` | **Incident Triage Review** | Examine Evidence Vault artifacts (`ping.json`, `mtr.txt`, `dns_records.json`, `tls_certificates.pem`, `arp_neighbors.json`) to detect anomalous network behavior. |
| `[4]` / `[k]` | **Kubernetes Pod Audit** | Audit Kubernetes pod statuses across all namespaces (`-A -o wide`); detect `CrashLoopBackOff`, restart loops, and pending containers. |
| `[5]` / `[t]` | **Threat Correlation** | Correlate live network topology with simulated threat vectors (SIGMA rules, port scans, brute force, DNS tunneling) and generate defensive hardening playbooks. |

### 4. Interactive Console Features
- **Provider Switcher (`[p]`)**: Switch active AI engine on the fly.
- **Model Switcher (`[m]`)**: Select model for the current provider.
- **Prompt Input (`[i]` / `[/]` / `[Space]`)**: Type free-form natural language queries.
- **Prompt History (`[↑]` / `[↓]`)**: Recall previous analyst queries.
- **Immediate Abort (`[Esc]`)**: Cancel in-progress inference cleanly.
- **Click-to-Copy (`[c]`)**: Instantly copy the AI's response to your system clipboard.
- **Export Signed Report (`[x]`)**: Save the full analysis as Markdown in `$XDG_CONFIG_HOME/vigilante/evidence/ai_reports/`, automatically signed with your **GPG key** if enabled.
- **Clear Conversation (`[l]`)**: Reset the current chat session.

### 5. Multi-Provider Cloud Configuration (`config.yaml`)
You can configure cloud API keys in `$XDG_CONFIG_HOME/vigilante/config.yaml` or set environment variables:

```yaml
ai:
  defaultProvider: "ollama"         # Default: ollama, anthropic, openai, gemini, deepseek, groq, openrouter
  ollama:
    host: "http://localhost:11434"   # Local Ollama address (or $OLLAMA_HOST)
    defaultModel: "llama3.2"         # Auto-detected local model
    temperature: 0.2
  anthropic:
    apiKey: ""                       # Or export ANTHROPIC_API_KEY
    defaultModel: "claude-3-5-sonnet-20241022"
  openai:
    apiKey: ""                       # Or export OPENAI_API_KEY
    defaultModel: "gpt-4o"
  gemini:
    apiKey: ""                       # Or export GEMINI_API_KEY / GOOGLE_API_KEY
    defaultModel: "gemini-2.0-flash"
  deepseek:
    apiKey: ""                       # Or export DEEPSEEK_API_KEY
    defaultModel: "deepseek-chat"
  groq:
    apiKey: ""                       # Or export GROQ_API_KEY
    defaultModel: "llama-3.3-70b-versatile"
  openrouter:
    apiKey: ""                       # Or export OPENROUTER_API_KEY
    defaultModel: "anthropic/claude-3.5-sonnet"
```

---

## 🧩 Modular Package Architecture

Every package extends `BaseModule` from `src/modules/base.js`:

```javascript
import { BaseModule } from './base.js';

export class MyCustomSecurityModule extends BaseModule {
  constructor() {
    super({
      id: 'custom-ids',
      name: 'Custom IDS',
      description: 'Network IDS sensor and packet analyzer',
      category: 'ids',
      version: '1.0.0',
      dependencies: ['opensearch']
    });
  }

  async install({ domain, certPath, keyPath, clusterName, onLog }) {
    // 1. Deploy manifests or Helm chart
    // 2. Configure Ingress with domain and certs
  }

  async uninstall({ clusterName, onLog }) {
    // Cleanup resources
  }

  async status({ domain, clusterName }) {
    // Return health and pod status
  }

  async getEndpoints({ domain }) {
    return [{ name: 'IDS Web UI', url: `https://ids.${domain}`, description: 'IDS Sensor UI' }];
  }
}
```

Register new modules in `src/modules/registry.js` to expose them across the CLI and interactive installer.

---

## 📋 Debug Logging (`/tmp/.vigilante.log`)

Vigilante includes a persistent, low-overhead debug file logger that records real-time lifecycle events to `/tmp/.vigilante.log`:

- **Recorded Information**:
  - Application startup arguments, active flags, and runtime mode.
  - Interactive keyboard inputs and workflow navigation triggers.
  - Subprocess shell execution (`exec` / `execStream`), commands executed, and output streams.
  - Kubernetes / Helm / k3d task state transitions.
  - Detailed error messages and full stack traces.

### Live Log Streaming
To monitor or debug operations in real-time, open a secondary terminal and run:
```bash
tail -f /tmp/.vigilante.log
```

---

## 📂 Project Structure

```
vigilante/
├── bin/
│   └── vigilante.js              # Executable entry point (Meow CLI & MCP dispatcher)
├── docs/                         # Comprehensive Technical Documentation Library
│   ├── ARCHITECTURE.md           # Deep architectural specification & data flow diagrams
│   ├── CLI_REFERENCE.md          # Complete reference manual for all 26 CLI commands
│   ├── MODULES_CATALOG.md        # Technical guide for all 12 security modules
│   ├── ENGINES_REFERENCE.md      # Technical manual for all 24 security engines
│   ├── MCP_CATALOG.md            # Model Context Protocol catalog (54 tools & 16 resources)
│   └── DEVELOPMENT_AND_TESTING.md # Developer setup, testing, and contribution guide
├── src/
│   ├── index.js                  # Programmatic library exports
│   ├── mcp/
│   │   └── server.js             # Model Context Protocol (MCP) Server for LLMs
│   ├── engine/                   # Core Security & Orchestration Engines (24 Engines)
│   │   ├── soar.js               # SOAR Active Containment Engine (isolate, freeze, block, quarantine)
│   │   ├── agent-soc.js          # Autonomous Agentic SOC Loop (ReAct investigator & NIST manifests)
│   │   ├── deception.js          # Autonomous Deception Mesh ("Canary Kube" honeytokens & decoys)
│   │   ├── purpleteam.js         # Autonomous Purple Team Arena (Red vs. Blue wargames & scorecards)
│   │   ├── remediation.js        # Self-Healing Auto-Remediator (unified diffs & auto-patching)
│   │   ├── forensics.js          # Deep PCAP Forensic Extraction (carving, TLS decryption, flow ladders)
│   │   ├── lineage.js            # Kernel-Native eBPF Lineage Tree (process hierarchy & LOLBins)
│   │   ├── cloudsec.js           # Multi-Cloud Workload Identity (IRSA/GCP WI) & CSPM storage audit
│   │   ├── datalake.js           # High-Throughput Security Data Lake (node:sqlite + DuckDB adapter)
│   │   ├── wasm.js               # Sandboxed WebAssembly (Wasm) Plugin Detection Engine
│   │   ├── cti.js                # Cyber Threat Intelligence Sync (Feodo, URLhaus, Suricata ET rules)
│   │   ├── kspm.js               # Continuous Kubernetes Security Posture Management (PSS/CIS)
│   │   ├── audit.js              # Shift-Left CI/CD Pipeline Auditor & SARIF v2.1.0 generator
│   │   ├── oobscan.js            # Out-of-Band Management Scanner (BMC, IPMI 2.0, RAKP-2 dump)
│   │   ├── dossier.js            # Unified Host Security Dossier & Composite CVSS Scorer
│   │   ├── mitre.js              # MITRE ATT&CK Matrix & Coverage Gap Engine
│   │   ├── recon.js              # Subnet Discovery & Passive Network Listening
│   │   ├── nuclei.js             # ProjectDiscovery Nuclei Template Vulnerability Scanner
│   │   ├── trivy.js              # Aqua Security Trivy Container & Filesystem Scanner
│   │   ├── kubeaudit.js          # Kubernetes Pod & SecurityContext Auditor
│   │   ├── netexec.js            # NetExec (nxc) Protocol Automation & Credential Tester
│   │   ├── zap.js                # OWASP ZAP Automated Web Application Security Scanner
│   │   ├── traffic.js            # Synthetic Network Traffic Generator for SIEM Validation
│   │   ├── evidence.js           # Incident Response Evidence Vault (net/host/data.ext)
│   │   ├── gpg.js                # GPG Cryptographic Non-Repudiation Signing & Verification
│   │   ├── certs.js              # mkcert CA & TLS Certificates Manager
│   │   ├── cluster.js            # k3d Cluster Lifecycle Provisioner
│   │   ├── k8s.js                # Kubernetes Safety Apply & API Readiness Engine
│   │   ├── hosts.js              # /etc/hosts Domain Resolution Sync & Cleanup (hostr)
│   │   ├── pods.js               # Live Kubernetes Pods Monitor (-A -o wide)
│   │   ├── helm.js               # Dynamic Helm Values Resolver & Exporter
│   │   ├── config.js             # XDG Base Directory Configuration & Theme Resolver
│   │   ├── instances.js          # Multi-Instance k3d Orchestration & Metadata Isolation
│   │   ├── nmap.js               # Network Reconnaissance & Subnet Scanner
│   │   ├── nmap-xml.js           # Nmap XML Parser & Topology Graph Builder
│   │   └── diagnostics.js        # Host Diagnostic Probes (ping, ab, mtr, curl, dig, tls, arp)
│   ├── modules/                  # Modular Security Stack (12 Packages)
│   │   ├── base.js               # Abstract BaseModule Contract & Lifecycle Interface
│   │   ├── registry.js           # Module Registry & Dependency Resolver
│   │   ├── vigil-soc/            # Vigil AI-Native SOC Investigation Platform
│   │   ├── vigil-local/          # Lightweight Local Agent Sandbox for Developers
│   │   ├── opensearch/           # OpenSearch SIEM Analytics & Dashboards
│   │   ├── wazuh/                # Wazuh Open-Source XDR/SIEM (indexer, manager, dashboard)
│   │   ├── bloodhound/           # BloodHound CE + Neo4j Graph Attack Paths
│   │   ├── falco/                # Falco eBPF Kernel Threat Detection DaemonSet
│   │   ├── suricata/             # Suricata High-Speed Network IDS/IPS Engine
│   │   ├── zeek/                 # Zeek Deep Network Protocol Metadata Engine
│   │   ├── zap/                  # OWASP ZAP Web Application Security Scanner
│   │   ├── flamingo/             # OpenSearch Flamingo Modern Web Interface
│   │   ├── kctf/                 # Google kCTF Cyber Range Platform
│   │   └── openvas/              # Greenbone Vulnerability Management (GVM) / OpenVAS
│   ├── ui/                       # React & Ink Terminal UI Components (19 Views)
│   │   ├── App.js                # Master Terminal View Controller & Router
│   │   ├── NavHub.js             # Central Operations Hub & 25-Action Dispatcher ([Tab])
│   │   ├── CommandPalette.js     # Global Command Palette Indexing 30 Workflows ([:])
│   │   ├── BattleStationView.js  # Cyber Defense Operations BattleStation ([b])
│   │   ├── DeceptionView.js      # Autonomous Canary Deception Mesh View ([y])
│   │   ├── PurpleTeamView.js     # Autonomous Purple Team Wargame Arena View ([w])
│   │   ├── ForensicsView.js      # Deep PCAP Forensic Extraction View ([z])
│   │   ├── LineageView.js        # Kernel-Native eBPF Process Lineage Tree View ([e])
│   │   ├── CloudSecView.js       # Multi-Cloud Workload Identity & CSPM View ([c])
│   │   ├── KspmView.js           # Continuous Kubernetes Posture Management View ([k])
│   │   ├── AuditView.js          # Shift-Left CI/CD Audit & SARIF View ([a])
│   │   ├── VulnView.js           # Unified Host Vulnerability Dossier View ([l])
│   │   ├── OOBScanView.js        # Out-of-Band Management & IPMI View ([o])
│   │   ├── KCTFView.js           # Google kCTF Cyber Range Challenge Manager ([k])
│   │   ├── PodsView.js           # Live Kubernetes Pods Monitor (-A -o wide table) ([p])
│   │   ├── ModulesView.js        # Interactive Security Modules Manager ([m])
│   │   ├── ValuesView.js         # Interactive Helm Values & $EDITOR Manager ([v])
│   │   ├── DataCollectionView.js # Interactive Nmap Scanner & Subnet Sweeper ([s])
│   │   ├── NmapVisualizerView.js # Interactive XML Topology & Port Matrix Visualizer ([x])
│   │   ├── ThreatSimView.js      # Network Threat Simulation Playbook Runner ([t])
│   │   ├── StatusDashboard.js    # Comprehensive Diagnostics Dashboard
│   │   ├── MenuBar.js            # Globally Context-Sensitive Keyboard Menu
│   │   ├── Header.js             # Terminal Banner & ASCII Styling
│   │   ├── TaskRunner.js         # Animated Task Spinner & Log Streamer
│   │   ├── ClipboardManager.js   # Click-to-Copy Provider & SGR Mouse Tracker
│   │   └── theme.js              # Theme Context & Color Palette Definitions
│   └── utils/
│       ├── exec.js               # Subprocess Execution & Streaming with Debug Logging
│       ├── editor.js             # Terminal TTY Suspension & $EDITOR Launcher
│       ├── clipboard.js          # Multi-Platform Clipboard Copy Utility
│       └── logger.js             # Centralized Debug File Logger (/tmp/.vigilante.log)
├── tests/                        # 54 Comprehensive Test Suites (100% Pass Rate)
│   ├── test-soar.js              # SOAR active containment & network isolation tests
│   ├── test-agent-soc.js         # Autonomous ReAct SOC & NIST incident manifest tests
│   ├── test-deception.js         # Canary ServiceAccounts, Secrets, & honeypot tests
│   ├── test-purpleteam.js        # Red vs. Blue wargames & MTTD/MTTR scorecard tests
│   ├── test-remediation.js       # Auto-remediation unified diffs & file patch tests
│   ├── test-forensics.js         # PCAP file carving, TLS decryption, & flow ladder tests
│   ├── test-lineage.js           # Process lineage trees & LOLBin anomaly tests
│   ├── test-cloudsec.js          # Multi-cloud workload identity & CSPM posture tests
│   ├── test-datalake.js          # Embedded Data Lake (SQLite & DuckDB) & threat hunt tests
│   ├── test-wasm.js              # Sandboxed WebAssembly plugin detection tests
│   ├── test-mcp.js               # Model Context Protocol (MCP) 54-tool verification tests
│   └── ... (43 additional unit and integration test suites)
├── values/                       # Exported starter & custom user Helm values overrides
├── values.example/               # Upstream Helm chart values templates
├── FIRSTRESPONSE.md              # Emergency Incident Response Playbook for breaches
├── design.md                     # Production System Design & Architectural Blueprint
├── package.json
└── README.md
```

---

### 📄 License

MIT License. See [LICENSE](LICENSE) for details.
