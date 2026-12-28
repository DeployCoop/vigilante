# `vigilante_lib` 2-Way Reconciliation Report (Wave 1 D11)

Automated baseline generated comparing `DeployCoop/vigilante/packages/vigilante_lib` vs `Eluvixos/eluvixos/packages/vigilante_lib`.

## Summary Counts

| Category | Count |
| :--- | ---: |
| Identical common files | 53 |
| Differing common files | 185 |
| `vigilante`-only files | 111 |
| `eluvixos`-only files | 92 |
| Classification: `keep-eluvixos` | 8 |
| Classification: `take-vigilante` | 0 |
| Classification: `manual-merge` | 177 |

## Security Preservation Rules

- **Preserved in `Eluvixos/eluvixos` (and backported to `DeployCoop/vigilante`):**
  - `src/engine/ssrf.js` (`assertSafeOutboundTarget`, `classifyIpRange`)
  - `src/modules/suricata/charts/suricata/templates/networkpolicy.yaml`
  - All SQL init scripts under `src/modules/vigil-soc/charts/vigil/files/database-init/`
  - RBAC/Authz + `resolvePathInside` guards in `src/mcp/server.js`
- **Staged from `DeployCoop/vigilante` into `Eluvixos/eluvixos`:**
  - `RedAiRangeModule`, `OpenCtiModule`, `ArtexModule` (`src/modules/{redairange,opencti,artex}/` and `src/engine/{redairange,opencti,artex}.js`)
  - `data/hunts/` & `data/detections/` assets where missing in `eluvixos`
  - `test/authz.test.js`

## Differing Common Files (185)

| Path | Disposition |
| :--- | :--- |
| `package.json` | `manual-merge` |
| `src/cli/authz.js` | `keep-eluvixos` |
| `src/cli/vigil.js` | `keep-eluvixos` |
| `src/engine/ad-runner.js` | `manual-merge` |
| `src/engine/adversary.js` | `manual-merge` |
| `src/engine/agent-soc.js` | `manual-merge` |
| `src/engine/attackgraph.js` | `manual-merge` |
| `src/engine/audit.js` | `manual-merge` |
| `src/engine/authz-ldap.js` | `manual-merge` |
| `src/engine/authz-oidc.js` | `manual-merge` |
| `src/engine/authz.js` | `manual-merge` |
| `src/engine/beaconing.js` | `manual-merge` |
| `src/engine/bloodhound.js` | `manual-merge` |
| `src/engine/certs.js` | `manual-merge` |
| `src/engine/cloudsec.js` | `manual-merge` |
| `src/engine/cluster.js` | `manual-merge` |
| `src/engine/config.js` | `manual-merge` |
| `src/engine/ctf-client.js` | `manual-merge` |
| `src/engine/ctf-tools.js` | `manual-merge` |
| `src/engine/cti.js` | `manual-merge` |
| `src/engine/datalake.js` | `manual-merge` |
| `src/engine/deception.js` | `manual-merge` |
| `src/engine/diagnostics.js` | `manual-merge` |
| `src/engine/dossier.js` | `manual-merge` |
| `src/engine/evidence.js` | `manual-merge` |
| `src/engine/evidencepack.js` | `manual-merge` |
| `src/engine/falco.js` | `manual-merge` |
| `src/engine/federation.js` | `manual-merge` |
| `src/engine/forensics.js` | `manual-merge` |
| `src/engine/gpg.js` | `manual-merge` |
| `src/engine/helm.js` | `manual-merge` |
| `src/engine/honeynet.js` | `manual-merge` |
| `src/engine/hosts.js` | `manual-merge` |
| `src/engine/instances.js` | `manual-merge` |
| `src/engine/k8s.js` | `manual-merge` |
| `src/engine/kctf.js` | `manual-merge` |
| `src/engine/kspm.js` | `manual-merge` |
| `src/engine/kubeaudit.js` | `manual-merge` |
| `src/engine/ledger.js` | `manual-merge` |
| `src/engine/lineage.js` | `manual-merge` |
| `src/engine/llm.js` | `manual-merge` |
| `src/engine/lsm.js` | `manual-merge` |
| `src/engine/memdump.js` | `manual-merge` |
| `src/engine/mitre.js` | `manual-merge` |
| `src/engine/nastymap/diff.js` | `manual-merge` |
| `src/engine/nastymap/exporter.js` | `manual-merge` |
| `src/engine/nastymap/geoip.js` | `manual-merge` |
| `src/engine/nastymap/index.js` | `manual-merge` |
| `src/engine/nastymap/parser.js` | `manual-merge` |
| `src/engine/nastymap/topology.js` | `manual-merge` |
| `src/engine/netexec.js` | `manual-merge` |
| `src/engine/nist.js` | `manual-merge` |
| `src/engine/nmap-xml.js` | `manual-merge` |
| `src/engine/nmap.js` | `manual-merge` |
| `src/engine/nuclei.js` | `manual-merge` |
| `src/engine/observability.js` | `manual-merge` |
| `src/engine/oobscan.js` | `manual-merge` |
| `src/engine/openvas.js` | `manual-merge` |
| `src/engine/pods.js` | `manual-merge` |
| `src/engine/prereqs.js` | `manual-merge` |
| `src/engine/purpleteam.js` | `manual-merge` |
| `src/engine/ransomware.js` | `manual-merge` |
| `src/engine/recon.js` | `manual-merge` |
| `src/engine/remediation.js` | `manual-merge` |
| `src/engine/rootkit.js` | `manual-merge` |
| `src/engine/scenarios.js` | `manual-merge` |
| `src/engine/sigma.js` | `manual-merge` |
| `src/engine/snapshot.js` | `manual-merge` |
| `src/engine/sniffer.js` | `manual-merge` |
| `src/engine/soar.js` | `manual-merge` |
| `src/engine/stixmisp.js` | `manual-merge` |
| `src/engine/supplychain.js` | `manual-merge` |
| `src/engine/swarmduel.js` | `manual-merge` |
| `src/engine/threats.js` | `manual-merge` |
| `src/engine/timeline.js` | `manual-merge` |
| `src/engine/tournament.js` | `manual-merge` |
| `src/engine/traffic.js` | `manual-merge` |
| `src/engine/trivy.js` | `manual-merge` |
| `src/engine/vectorcti.js` | `manual-merge` |
| `src/engine/vigil-sync.js` | `manual-merge` |
| `src/engine/warroom.js` | `manual-merge` |
| `src/engine/wasm.js` | `manual-merge` |
| `src/engine/yarascan.js` | `manual-merge` |
| `src/engine/zap.js` | `manual-merge` |
| `src/index.js` | `manual-merge` |
| `src/mcp/server.js` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/Chart.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/templates/app-deployment.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/templates/ingress.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/templates/neo4j-deployment.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/bloodhound/charts/bloodhound/templates/postgres-statefulset.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/templates/secret.yaml` | `manual-merge` |
| `src/modules/bloodhound/charts/bloodhound/values.yaml` | `manual-merge` |
| `src/modules/bloodhound/index.js` | `manual-merge` |
| `src/modules/bloodhound/values/bloodhound.yaml` | `manual-merge` |
| `src/modules/falco/charts/falco/templates/daemonset.yaml` | `manual-merge` |
| `src/modules/falco/charts/falco/templates/ingress.yaml` | `manual-merge` |
| `src/modules/falco/charts/falco/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/falco/charts/falco/templates/rbac.yaml` | `manual-merge` |
| `src/modules/falco/charts/falco/templates/sidekick-deployment.yaml` | `manual-merge` |
| `src/modules/falco/charts/falco/values.yaml` | `manual-merge` |
| `src/modules/falco/index.js` | `manual-merge` |
| `src/modules/falco/values/falco.yaml` | `manual-merge` |
| `src/modules/flamingo/charts/flamingo/templates/deployment.yaml` | `manual-merge` |
| `src/modules/flamingo/charts/flamingo/values.yaml` | `manual-merge` |
| `src/modules/flamingo/index.js` | `manual-merge` |
| `src/modules/flamingo/values/flamingo.yaml` | `manual-merge` |
| `src/modules/kctf/index.js` | `manual-merge` |
| `src/modules/kctf/manifests/01-rbac.yaml` | `manual-merge` |
| `src/modules/kctf/manifests/02-kctf-portal.yaml` | `manual-merge` |
| `src/modules/kctf/manifests/03-sample-challenges.yaml` | `manual-merge` |
| `src/modules/kctf/values/kctf.yaml` | `manual-merge` |
| `src/modules/opensearch/index.js` | `manual-merge` |
| `src/modules/opensearch/values/opensearch-dashboards.yaml` | `manual-merge` |
| `src/modules/opensearch/values/opensearch.yaml` | `manual-merge` |
| `src/modules/openvas/charts/openvas/templates/deployment.yaml` | `manual-merge` |
| `src/modules/openvas/charts/openvas/templates/ingress.yaml` | `manual-merge` |
| `src/modules/openvas/charts/openvas/templates/init-configmap.yaml` | `manual-merge` |
| `src/modules/openvas/charts/openvas/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/openvas/charts/openvas/templates/secret.yaml` | `manual-merge` |
| `src/modules/openvas/charts/openvas/values.yaml` | `manual-merge` |
| `src/modules/openvas/index.js` | `manual-merge` |
| `src/modules/openvas/values/openvas.yaml` | `manual-merge` |
| `src/modules/registry.js` | `manual-merge` |
| `src/modules/suricata/charts/suricata/templates/daemonset.yaml` | `manual-merge` |
| `src/modules/suricata/charts/suricata/templates/ingress.yaml` | `manual-merge` |
| `src/modules/suricata/charts/suricata/values.yaml` | `manual-merge` |
| `src/modules/suricata/index.js` | `manual-merge` |
| `src/modules/vigil-local/index.js` | `manual-merge` |
| `src/modules/vigil-local/values/vigil.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/.helmignore` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/Chart.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/README.md` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/NOTES.txt` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/_env.tpl` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/_helpers.tpl` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/agent-serve-deployment.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/agent-worker-deployment.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/agent-worker-scaledobject.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/backend-deployment.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/bifrost-configmap.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/bifrost-service.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/configmap.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/daemon-statefulset.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/llm-worker-deployment.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/llm-worker-scaledobject.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/vigil-soc/charts/vigil/templates/pgadmin-deployment.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/postgres-statefulset.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/redis-secret.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/redis-statefulset.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/secret.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/servicemonitor.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/splunk-statefulset.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/templates/tests/test-connection.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/values-dev.yaml` | `manual-merge` |
| `src/modules/vigil-soc/charts/vigil/values.yaml` | `manual-merge` |
| `src/modules/vigil-soc/index.js` | `manual-merge` |
| `src/modules/vigil-soc/values/vigil.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/files/internal_users.yml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/files/opensearch.yml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/configmap.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/dashboard-deployment.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/indexer-statefulset.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/ingress.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/manager-statefulset.yaml` | `manual-merge` |
| `src/modules/wazuh/charts/wazuh/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/wazuh/charts/wazuh/values.yaml` | `manual-merge` |
| `src/modules/wazuh/index.js` | `manual-merge` |
| `src/modules/wazuh/values/wazuh.yaml` | `manual-merge` |
| `src/modules/zap/charts/zap/Chart.yaml` | `manual-merge` |
| `src/modules/zap/charts/zap/templates/deployment.yaml` | `manual-merge` |
| `src/modules/zap/charts/zap/templates/ingress.yaml` | `manual-merge` |
| `src/modules/zap/charts/zap/templates/networkpolicy.yaml` | `keep-eluvixos` |
| `src/modules/zap/charts/zap/templates/secret.yaml` | `manual-merge` |
| `src/modules/zap/charts/zap/values.yaml` | `manual-merge` |
| `src/modules/zap/index.js` | `manual-merge` |
| `src/modules/zap/values/zap.yaml` | `manual-merge` |
| `src/modules/zeek/charts/zeek/templates/daemonset.yaml` | `manual-merge` |
| `src/modules/zeek/charts/zeek/templates/ingress.yaml` | `manual-merge` |
| `src/modules/zeek/charts/zeek/values.yaml` | `manual-merge` |
| `src/modules/zeek/index.js` | `manual-merge` |
| `src/utils/exec.js` | `manual-merge` |
| `src/utils/logger.js` | `manual-merge` |
