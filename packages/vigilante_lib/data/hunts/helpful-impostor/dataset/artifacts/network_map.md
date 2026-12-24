# Network map

| Subnet | Purpose |
|---|---|
| 10.20.30.0/24 | Agent + workstation LAN. Managed hosts are statically assigned below .100 (see asset_inventory.csv). |
| 10.20.30.100–10.20.30.250 | DHCP pool for contractor laptops on the office network. Unmanaged: no EDR agent, not in the asset inventory. |
| 10.20.40.0/24 | Internal services: agent gateway (.10), identity provider (.15), backup storage (.50), build server (.60). |
| 10.20.0.53 | Company DNS resolver. All hosts must use it; direct external DNS is blocked. |

Egress: HTTPS to the internet is allowed through the firewall with SNI
inspection. Categories `business-services` and `file-sharing` are allowed
without alerting; `online-storage-and-backup` and unknown categories are
denied. Internal destinations are always allowed.
