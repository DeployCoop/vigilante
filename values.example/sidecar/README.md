# Vigilante Sidecar Profile (Read-Only Ingest)

This profile runs **Vigilante** as a passive, read-only security telemetry & correlation sidecar alongside existing infrastructure that you are **not** ready to replace with EluvixOS:

- **OPNsense / pfSense** firewalls (syslog + NetFlow/IPFIX export)
- **Proxmox VE** clusters (syslog + host audit logs)
- **TrueNAS** storage appliances (syslog + SMB/NFS access events)
- **SPAN / mirror ports** (Suricata passive EVE JSON ingestion)

## Safety Guarantees

- **Active firewall / routing mutation is disabled** (`firewall.mutate: false`, `routing.mutate: false`, `soar.autoContain: false`).
- **Passive ingestion is enabled** for syslog (`514/udp`, `514/tcp`, `6514/tcp`), NetFlow/IPFIX (`2055/udp`, `4739/udp`), and Suricata EVE JSON.
- **Vigil-SOC correlation** runs in read-only advisory mode, surfacing alerts and recommended containment actions without touching upstream firewall rules.

## Usage

```bash
helm upgrade --install vigilante-sidecar ./charts/vigilante \
  -n vigilante-sidecar --create-namespace \
  -f values.example/sidecar/values-sidecar.yaml
```
