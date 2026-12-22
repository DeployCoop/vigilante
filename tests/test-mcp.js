import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createVigilanteMcpServer, redactMcpSecrets } from '../src/mcp/server.js';
import { saveEvidenceFile } from '../src/engine/evidence.js';

// CTF flag derivation fails closed without an operator-configured secret;
// provide one for this test process (the MCP server runs in-process here).
process.env.VIGILANTE_CTF_SECRET = process.env.VIGILANTE_CTF_SECRET || 'test-mcp-secret';

async function runTests() {
  console.log('🧪 Testing Vigilante Model Context Protocol (MCP) Server for LLMs...');

  const server = createVigilanteMcpServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name: 'vigilante-test-client', version: '0.1.0' },
    { capabilities: {} }
  );

  await server.connect(serverTransport);
  await client.connect(clientTransport);

  // Test 1: List Resources
  const resourcesRes = await client.listResources();
  const resources = resourcesRes.resources || [];
  if (resources.length < 9) {
    throw new Error(`Expected at least 9 resources, got: ${resources.length}`);
  }
  const resourceUris = resources.map(r => r.uri);
  const expectedUris = [
    'vigilante://hosts',
    'vigilante://topology',
    'vigilante://evidence',
    'vigilante://pods',
    'vigilante://clusters',
    'vigilante://modules',
    'vigilante://scans',
    'vigilante://config',
    'vigilante://threats'
  ];
  for (const exp of expectedUris) {
    if (!resourceUris.includes(exp)) {
      throw new Error(`Missing expected resource: ${exp}`);
    }
  }
  console.log(`✔ Test 1 passed: Discovered ${resources.length} MCP resources (hosts, topology, evidence, pods, clusters, modules, scans, config, threats).`);

  // Test 2: List Resource Templates
  const templatesRes = await client.listResourceTemplates();
  const templates = templatesRes.resourceTemplates || [];
  if (templates.length < 4) {
    throw new Error(`Expected at least 4 resource templates, got: ${templates.length}`);
  }
  console.log(`✔ Test 2 passed: Discovered ${templates.length} parameterized resource templates.`);

  // Test 3: Read Core Resources
  const configContent = await client.readResource({ uri: 'vigilante://config' });
  if (!configContent.contents?.[0]?.text) {
    throw new Error('Failed to read vigilante://config');
  }
  const parsedCfg = JSON.parse(configContent.contents[0].text);
  if (!parsedCfg.config) {
    throw new Error('Config resource missing config object');
  }

  const modulesContent = await client.readResource({ uri: 'vigilante://modules' });
  const parsedModules = JSON.parse(modulesContent.contents[0].text);
  if (!Array.isArray(parsedModules.modules) || parsedModules.modules.length === 0) {
    throw new Error('Modules resource missing module definitions');
  }
  console.log(`✔ Test 3 passed: Successfully read static resources (config & ${parsedModules.modules.length} modules).`);

  // Test 4: List Available Tools
  const toolsRes = await client.listTools();
  const tools = toolsRes.tools || [];
  if (tools.length < 14) {
    throw new Error(`Expected at least 14 MCP tools, got: ${tools.length}`);
  }
  const toolNames = tools.map(t => t.name);
  const expectedTools = [
    'list_hosts',
    'get_host_details',
    'query_topology',
    'list_evidence',
    'run_diagnostic',
    'run_triage_capture',
    'run_nmap_scan',
    'verify_evidence_signature',
    'get_pods',
    'get_pod_logs',
    'describe_pod',
    'get_cluster_status',
    'list_threat_playbooks',
    'run_threat_simulation',
    'opencti_status',
    'opencti_lookup',
    'opencti_sync_indicators',
    'opencti_create_indicator',
    'opencti_push_stix',
    'artex_status',
    'artex_list_projects',
    'artex_list_campaigns',
    'artex_get_findings',
    'artex_start_campaign'
  ];
  for (const exp of expectedTools) {
    if (!toolNames.includes(exp)) {
      throw new Error(`Missing expected tool: ${exp}`);
    }
  }
  console.log(`✔ Test 4 passed: Discovered ${tools.length} callable MCP tools for LLMs.`);

  // Test 5: Call Tool: list_hosts
  const listHostsRes = await client.callTool({
    name: 'list_hosts',
    arguments: { state: 'all' }
  });
  const parsedHosts = JSON.parse(listHostsRes.content[0].text);
  if (!Array.isArray(parsedHosts.hosts)) {
    throw new Error('list_hosts did not return an array of hosts');
  }
  console.log(`✔ Test 5 passed: list_hosts tool executed successfully (${parsedHosts.total} hosts found).`);

  // Test 6: Call Tool: query_topology
  const topRes = await client.callTool({
    name: 'query_topology',
    arguments: {}
  });
  const parsedTop = JSON.parse(topRes.content[0].text);
  if (typeof parsedTop.networksCount !== 'number') {
    throw new Error('query_topology did not return network count');
  }
  console.log(`✔ Test 6 passed: query_topology tool executed successfully (${parsedTop.networksCount} networks).`);

  // Test 7: Call Tool: list_evidence & save dummy artifact
  await saveEvidenceFile('10.0.1.0/24', '10.0.1.5', 'mcp_test_evidence.txt', 'MCP evidence dump test content');
  const evidenceRes = await client.callTool({
    name: 'list_evidence',
    arguments: { network: '10.0.1.0_24' }
  });
  const parsedEv = JSON.parse(evidenceRes.content[0].text);
  if (!Array.isArray(parsedEv.networks)) {
    throw new Error('list_evidence did not return networks array');
  }
  console.log('✔ Test 7 passed: list_evidence tool discovered evidence vault hierarchy.');

  // Test 8: Call Tool: run_diagnostic (ping). AB-13: active probing is
  // confirm-gated, so confirm is supplied here.
  const pingRes = await client.callTool({
    name: 'run_diagnostic',
    arguments: { tool: 'ping', host: '127.0.0.1', count: 1, confirm: true }
  });
  const parsedPing = JSON.parse(pingRes.content[0].text);
  if (parsedPing.diagnostic !== 'ping' || !parsedPing.result) {
    throw new Error('run_diagnostic (ping) failed to return result');
  }
  console.log(`✔ Test 8 passed: run_diagnostic executed live ping probe (${parsedPing.result.alive ? 'Host Alive' : 'Unreachable'}).`);

  // Test 9: Call Tool: get_cluster_status
  const clusterRes = await client.callTool({
    name: 'get_cluster_status',
    arguments: { clusterName: 'vigilante-dev', domain: 'vigilante.local' }
  });
  const parsedCluster = JSON.parse(clusterRes.content[0].text);
  if (!parsedCluster.domain || !Array.isArray(parsedCluster.modules)) {
    throw new Error('get_cluster_status did not return domain/modules');
  }
  console.log(`✔ Test 9 passed: get_cluster_status returned cluster metadata and ${parsedCluster.modules.length} module states.`);

  // Test 10: Call Tool: list_threat_playbooks
  const playbooksRes = await client.callTool({
    name: 'list_threat_playbooks',
    arguments: {}
  });
  const parsedPlaybooks = JSON.parse(playbooksRes.content[0].text);
  if (!Array.isArray(parsedPlaybooks.playbooks) || parsedPlaybooks.playbooks.length < 7) {
    throw new Error('list_threat_playbooks did not return expected scenarios');
  }
  console.log(`✔ Test 10 passed: list_threat_playbooks returned ${parsedPlaybooks.playbooks.length} modular attack scenarios.`);

  // Test 11: Call new threat scanner tools via MCP
  // run_nuclei_scan is destructive-gated (R02): active scanning requires
  // an explicit confirm.
  const nucleiToolRes = await client.callTool({
    name: 'run_nuclei_scan',
    arguments: { target: '127.0.0.1', profile: 'cves', confirm: true }
  });
  const parsedNuclei = JSON.parse(nucleiToolRes.content[0].text);
  if (parsedNuclei.status !== 'success' || !parsedNuclei.id) {
    throw new Error('run_nuclei_scan did not return success status');
  }
  console.log('✔ Test 11 passed: run_nuclei_scan executed successfully via MCP.');

  // Test 12: Call get_host_dossier via MCP
  const dossierRes = await client.callTool({
    name: 'get_host_dossier',
    arguments: { target: '127.0.0.1' }
  });
  const parsedDossier = JSON.parse(dossierRes.content[0].text);
  if (!parsedDossier.target || typeof parsedDossier.riskScore !== 'number') {
    throw new Error('get_host_dossier did not return valid dossier');
  }
  console.log(`✔ Test 12 passed: get_host_dossier executed via MCP (Risk: ${parsedDossier.riskScore}/100 [${parsedDossier.riskTier}]).`);

  // Test 13: Call generate_mitre_report via MCP
  const mitreRes = await client.callTool({
    name: 'generate_mitre_report',
    arguments: { saveEvidence: false }
  });
  if (!mitreRes.content[0]?.text?.includes('MITRE ATT&CK')) {
    throw new Error('generate_mitre_report did not return markdown report');
  }
  console.log('✔ Test 13 passed: generate_mitre_report returned MITRE ATT&CK matrix via MCP.');

  // Test 14: Call spawn_ctf_sandbox via MCP
  // spawn_ctf_sandbox is destructive-gated (R02): provisioning a sandbox
  // requires an explicit confirm.
  const spawnRes = await client.callTool({
    name: 'spawn_ctf_sandbox',
    arguments: { challengeId: 'web-flag-leak', teamId: 'mcp-test-team', mock: true, confirm: true }
  });
  const parsedSpawn = JSON.parse(spawnRes.content[0].text);
  if (!parsedSpawn.id || !parsedSpawn.connectionUrl) {
    throw new Error('spawn_ctf_sandbox failed to return valid sandbox record');
  }
  if ('flag' in parsedSpawn || 'manifest' in parsedSpawn) {
    throw new Error('spawn_ctf_sandbox must not expose the flag or flag-bearing manifest');
  }
  console.log(`✔ Test 14 passed: spawn_ctf_sandbox provisioned isolated sandbox (${parsedSpawn.id}) via MCP.`);

  // Test 15: Call list_ctf_sandboxes via MCP
  const listSbxRes = await client.callTool({
    name: 'list_ctf_sandboxes',
    arguments: { teamId: 'mcp-test-team' }
  });
  const parsedListSbx = JSON.parse(listSbxRes.content[0].text);
  if (!Array.isArray(parsedListSbx.sandboxes) || parsedListSbx.count < 1) {
    throw new Error('list_ctf_sandboxes failed to find spawned sandbox');
  }
  console.log(`✔ Test 15 passed: list_ctf_sandboxes returned ${parsedListSbx.count} active sandboxes via MCP.`);

  // Test 16: Call ctf_weak_rsa_analyzer via MCP
  const rsaRes = await client.callTool({
    name: 'ctf_weak_rsa_analyzer',
    arguments: { n: '3233', e: '17', method: 'trial_division' }
  });
  const parsedRsa = JSON.parse(rsaRes.content[0].text);
  if (!parsedRsa.factorized || parsedRsa.p !== '53' || parsedRsa.q !== '61') {
    throw new Error('ctf_weak_rsa_analyzer failed to factor weak modulus');
  }
  console.log('✔ Test 16 passed: ctf_weak_rsa_analyzer factored composite modulus via MCP.');

  // Test 17: Call ask_ctf_crash_analyzer via MCP
  const crashRes = await client.callTool({
    name: 'ask_ctf_crash_analyzer',
    arguments: { crashLog: 'Program received signal SIGSEGV, Segmentation fault. $rip: 0x0000000041346141' }
  });
  const parsedCrash = JSON.parse(crashRes.content[0].text);
  if (!parsedCrash.signal?.includes('SIGSEGV') || parsedCrash.deBruijnOffset !== 12) {
    throw new Error('ask_ctf_crash_analyzer failed to detect SIGSEGV or De Bruijn cyclic offset');
  }
  console.log(`✔ Test 17 passed: ask_ctf_crash_analyzer extracted offset ${parsedCrash.deBruijnOffset} via MCP.`);

  // Test 18: spawn_ctf_sandbox WITHOUT a mock argument defaults to real
  // mode (B15 follow-up, decided 2026-10-19 - consistent with the CLI
  // flag and the engine, whose default was already false). A kubectl
  // stub on PATH records the attempt; the stub exits 1, so the tool
  // call errors - what matters is that kubectl was invoked at all,
  // which mock mode never does.
  if (process.platform !== 'win32') {
    const stubDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigilante-mcp-stub-'));
    const callsLog = path.join(stubDir, 'kubectl-calls.log');
    fs.writeFileSync(path.join(stubDir, 'kubectl'), `#!/bin/sh\necho called >> ${callsLog}\nexit 1\n`, { mode: 0o755 });
    const oldPath = process.env.PATH;
    process.env.PATH = `${stubDir}:${oldPath}`;
    try {
      await client.callTool({
        name: 'spawn_ctf_sandbox',
        arguments: { challengeId: 'web-auth-bypass', teamId: `mcp-default-team-${process.pid}`, confirm: true }
      });
    } catch {
      // Expected: the stub kubectl exits 1, so the real-mode apply fails
      // and the MCP client surfaces it as an error. That failure IS the
      // evidence the real path ran - mock mode would have succeeded
      // silently without ever invoking kubectl.
    } finally {
      process.env.PATH = oldPath;
    }
    if (!fs.existsSync(callsLog)) {
      throw new Error('spawn_ctf_sandbox without mock must attempt kubectl (real mode is the default)');
    }
    console.log('✔ Test 18 passed: spawn_ctf_sandbox defaults to real mode (mock is opt-in).');
  }

  // Test 19 (R02): a destructive tool called WITHOUT confirm is rejected
  // before its handler runs — no engine call happens, so this is safe to
  // assert against isolate_workload (SOAR containment).
  const noConfirmRes = await client.callTool({
    name: 'isolate_workload',
    arguments: { podName: 'never-should-isolate', namespace: 'default' }
  });
  if (!noConfirmRes.isError) {
    throw new Error('isolate_workload without confirm must be rejected with isError');
  }
  const noConfirmText = noConfirmRes.content[0]?.text || '';
  if (!noConfirmText.includes('isolate_workload') || !noConfirmText.includes('confirm: true')) {
    throw new Error(`Confirmation rejection must name the tool and the confirm requirement, got: ${noConfirmText}`);
  }
  console.log('✔ Test 19 passed: destructive tool without confirm is rejected with a named error.');

  // Test 20 (R02): the ListTools response marks every destructive tool
  // with a `confirm` boolean argument and a description note.
  const destructiveTools = [
    'uninstall_module', 'reset_module', 'spin_up_challenge',
    'spawn_ctf_sandbox', 'delete_ctf_challenge', 'bridge_redairange_to_ctf',
    'isolate_workload', 'release_isolation', 'investigate_incident',
    'deploy_canary_asset', 'deploy_ransomware_canaries',
    'start_canary_webhook_listener', 'deploy_honeynet_mesh',
    'plant_deception_breadcrumbs', 'capture_container_snapshot',
    'run_nmap_scan', 'run_oob_scan', 'run_recon_scan', 'run_nuclei_scan',
    'run_trivy_audit', 'run_kube_audit', 'run_netexec_audit', 'run_zap_scan',
    'run_openvas_scan', 'run_triage_capture',
    'run_threat_simulation', 'run_dynamic_adversary_simulation', 'replay_pcap',
    'broadcast_mesh_threat', 'opencti_create_indicator', 'opencti_push_stix',
    'ingest_bloodhound_data', 'artex_start_campaign', 'get_openvas_credentials',
    'vigil_sync_ldap_users',
    // AB-12 sensitive-read tier
    'export_rakp_hashes', 'list_canary_tokens', 'get_pod_logs', 'describe_pod',
    'query_security_datalake', 'get_oob_scan_details',
    'artex_status', 'artex_list_projects', 'artex_list_campaigns',
    // AB-13 active/mutating tier
    'run_diagnostic', 'run_ad_sla_check', 'opencti_sync_indicators',
    'append_audit_ledger', 'export_rfc3161_evidence_pack',
    'inspect_process_memory', 'scan_process_yara', 'scan_kernel_rootkits',
    'run_pipeline_audit',
    // AB-13 conditionally gated (writing mode only)
    'get_host_dossier', 'generate_mitre_report', 'generate_kspm_scorecard',
    'run_purple_simulation'
  ];
  const toolsByName = new Map(tools.map(t => [t.name, t]));
  for (const toolName of destructiveTools) {
    const tool = toolsByName.get(toolName);
    if (!tool) throw new Error(`Destructive tool missing from listing: ${toolName}`);
    if (tool.inputSchema?.properties?.confirm?.type !== 'boolean') {
      throw new Error(`Destructive tool ${toolName} must declare a boolean confirm argument`);
    }
    if (!tool.description.includes('confirm: true')) {
      throw new Error(`Destructive tool ${toolName} must note the confirm requirement in its description`);
    }
  }
  // And a read-only tool must NOT carry the gate.
  if (toolsByName.get('list_hosts')?.inputSchema?.properties?.confirm) {
    throw new Error('Read-only tool list_hosts must not declare a confirm argument');
  }
  console.log(`✔ Test 20 passed: all ${destructiveTools.length} gated tools (destructive + sensitive-read + active/mutating + conditional) declare confirm in the listing.`);

  // Test 21 (R10): query_security_datalake rejects non-SELECT SQL, and
  // accepts a plain SELECT (empty lake returns zero rows, not an error).
  try {
    await client.callTool({
      name: 'query_security_datalake',
      arguments: { sql: 'DROP TABLE security_events', confirm: true }
    });
    throw new Error('query_security_datalake must reject DROP TABLE');
  } catch (err) {
    if (!/only a single SELECT/i.test(err.message)) throw err;
  }
  try {
    await client.callTool({
      name: 'query_security_datalake',
      arguments: { sql: "SELECT * FROM security_events WHERE indicator = 'x'; DELETE FROM security_events", confirm: true }
    });
    throw new Error('query_security_datalake must reject multi-statement SQL');
  } catch (err) {
    if (!/multiple statements|only a single SELECT/i.test(err.message)) throw err;
  }
  const selectRes = await client.callTool({
    name: 'query_security_datalake',
    arguments: { sql: 'SELECT count(*) as total FROM security_events', confirm: true }
  });
  const parsedSelect = JSON.parse(selectRes.content[0].text);
  if (!Array.isArray(parsedSelect.rows)) {
    throw new Error('query_security_datalake did not return rows for a valid SELECT');
  }
  console.log('✔ Test 21 passed: query_security_datalake rejects DROP/multi-statement SQL and runs plain SELECTs.');

  // Test 22 (R17): run_nmap_scan rejects disallowed custom args, and
  // accepts allowlisted ones. The rejected call must fail on the
  // allowlist (not the confirm gate — confirm is supplied). The accepted
  // call passes the gate and the allowlist: nmap may or may not be
  // installed here, so any failure after that point must not be about
  // custom args or confirmation.
  try {
    await client.callTool({
      name: 'run_nmap_scan',
      arguments: { target: '127.0.0.1', profile: 'custom', customArgs: '--script vuln', confirm: true }
    });
    throw new Error('run_nmap_scan must reject --script in customArgs');
  } catch (err) {
    if (!/Custom args rejected/i.test(err.message)) throw err;
  }
  try {
    await client.callTool({
      name: 'run_nmap_scan',
      arguments: { target: '127.0.0.1', profile: 'custom', customArgs: '-T4 --top-ports 10', confirm: true }
    });
  } catch (err) {
    if (/Custom args rejected|confirm/i.test(err.message)) throw err;
    // nmap missing (or another engine failure) is fine here: the point
    // is the call got past the dispatcher gates to the engine.
  }
  try {
    await client.callTool({
      name: 'run_oob_scan',
      arguments: { target: '127.0.0.1', profile: 'custom', customArgs: '-o /tmp/evil.out', confirm: true }
    });
    throw new Error('run_oob_scan must reject -o in customArgs');
  } catch (err) {
    if (!/Custom args rejected/i.test(err.message)) throw err;
  }
  console.log('✔ Test 22 passed: scanner customArgs are normalized and allowlisted in the dispatcher.');

  // Test 23 (R11): a hostile SIGMA condition is rejected before any SQL
  // runs, and a valid rule still transpiles and hunts.
  try {
    await client.callTool({
      name: 'run_sigma_threat_hunt',
      arguments: {
        rule: JSON.stringify({
          title: 'Hostile',
          detection: {
            selection: { 'destination.port': 445 },
            condition: 'selection; DROP TABLE security_events'
          }
        })
      }
    });
    throw new Error('run_sigma_threat_hunt must reject a hostile condition');
  } catch (err) {
    if (!/Invalid SIGMA condition/i.test(err.message)) throw err;
  }
  const sigmaRes = await client.callTool({
    name: 'transpile_sigma_to_sql',
    arguments: {
      rule: JSON.stringify({
        title: 'SMB lateral',
        level: 'high',
        tags: ['attack.t1021.002'],
        detection: {
          selection: { 'destination.port': 445, severity: 'HIGH' },
          condition: 'selection'
        }
      })
    }
  });
  const parsedSigma = JSON.parse(sigmaRes.content[0].text);
  if (!parsedSigma.sql.includes('dest_port = 445')) {
    throw new Error(`transpile_sigma_to_sql did not transpile the valid rule: ${parsedSigma.sql}`);
  }
  console.log('✔ Test 23 passed: hostile SIGMA conditions are rejected; valid rules still transpile.');

  // Test 24 (R16): broadcast_mesh_threat reports honestly — local-only,
  // nothing sent. The call itself is destructive-gated, so confirm is
  // required to reach the handler at all.
  const meshRes = await client.callTool({
    name: 'broadcast_mesh_threat',
    arguments: { indicator: '198.51.100.99', type: 'IP', severity: 'CRITICAL', reason: 'MCP test', peers: ['peer-a'], confirm: true }
  });
  const parsedMesh = JSON.parse(meshRes.content[0].text);
  if (parsedMesh.broadcast.delivery !== 'local-only' || parsedMesh.broadcast.sentTo !== 0) {
    throw new Error(`broadcast_mesh_threat must report local-only delivery, got: ${JSON.stringify(parsedMesh.broadcast)}`);
  }
  if (parsedMesh.broadcast.delivered[0]?.status !== 'NOT_SENT') {
    throw new Error('broadcast_mesh_threat must report NOT_SENT per peer');
  }
  console.log('✔ Test 24 passed: broadcast_mesh_threat reports local-only delivery honestly.');

  // Test 25 (AB-12/AB-13): every sensitive-read and active/mutating tool
  // is rejected without confirm, before its handler runs (so no engine
  // call happens and this is safe to assert for all of them).
  const newlyGatedTools = [
    'export_rakp_hashes', 'list_canary_tokens', 'get_pod_logs', 'describe_pod',
    'query_security_datalake', 'get_oob_scan_details',
    'artex_status', 'artex_list_projects', 'artex_list_campaigns',
    'run_diagnostic', 'run_ad_sla_check', 'opencti_sync_indicators',
    'append_audit_ledger', 'export_rfc3161_evidence_pack',
    'inspect_process_memory', 'scan_process_yara', 'scan_kernel_rootkits',
    'run_pipeline_audit'
  ];
  for (const toolName of newlyGatedTools) {
    const res = await client.callTool({ name: toolName, arguments: {} });
    const text = res.content[0]?.text || '';
    if (!res.isError || !text.includes(toolName) || !text.includes('confirm: true')) {
      throw new Error(`${toolName} without confirm must be gate-rejected, got: ${text}`);
    }
  }
  console.log(`✔ Test 25 passed: all ${newlyGatedTools.length} sensitive-read/active tools reject calls without confirm.`);

  // Test 26 (AB-13): conditional gates — writing modes need confirm,
  // plain modes and opt-in-save defaults do not write.
  for (const [toolName, args] of [
    ['get_host_dossier', { target: '127.0.0.1', refresh: true }],
    ['generate_mitre_report', { saveEvidence: true }],
    ['generate_kspm_scorecard', { saveEvidence: true }],
    ['run_purple_simulation', { saveReport: true }]
  ]) {
    const res = await client.callTool({ name: toolName, arguments: args });
    if (!res.isError || !(res.content[0]?.text || '').includes('confirm: true')) {
      throw new Error(`${toolName} writing mode without confirm must be gate-rejected`);
    }
  }
  const mitreDefaultRes = await client.callTool({
    name: 'generate_mitre_report',
    arguments: {}
  });
  if (!mitreDefaultRes.content[0]?.text?.includes('MITRE ATT&CK')) {
    throw new Error('generate_mitre_report default (no save) must return the report ungated');
  }
  console.log('✔ Test 26 passed: refresh/save modes are confirm-gated; report generation defaults to no-save.');

  // Test 27 (AB-12): config resource + redactor never expose secrets.
  const redactedFixture = redactMcpSecrets({
    defaults: { clusterName: 'vigilante-dev', clusterProvider: 'k3s' },
    llm: { anthropic: { apiKey: 'sk-fixture-not-a-real-key-1234567890' } },
    ctf: { flagSecret: 'fixture-flag-secret' },
    ledger: { signingSecret: 'fixture-signing-secret' },
    nested: [{ password: 'fixture-password', hashPresent: true, totalRakpHashes: 3 }],
    note: 'Authorization: Bearer fixturetokenvalue1234567890'
  });
  const fixtureText = JSON.stringify(redactedFixture);
  for (const leaked of ['sk-fixture', 'fixture-flag-secret', 'fixture-signing-secret', 'fixture-password', 'fixturetokenvalue']) {
    if (fixtureText.includes(leaked)) throw new Error(`redactMcpSecrets leaked: ${leaked}`);
  }
  if (redactedFixture.defaults.clusterName !== 'vigilante-dev'
      || redactedFixture.nested[0].hashPresent !== true
      || redactedFixture.nested[0].totalRakpHashes !== 3) {
    throw new Error('redactMcpSecrets must preserve non-secret values, presence flags, and counts');
  }
  const cfgRes = await client.readResource({ uri: 'vigilante://config' });
  const cfgText = cfgRes.contents[0].text;
  const cfgParsed = JSON.parse(cfgText);
  if (cfgParsed.redacted !== true) throw new Error('config resource must declare redaction');
  const secretKeyRe = /(api[-_]?key|secret|token|password|credential)/i;
  const walk = (v, k = '') => {
    if (typeof v === 'string' && v !== '' && v !== '[REDACTED]' && secretKeyRe.test(k)) {
      throw new Error(`config resource exposes a secret-named value at key: ${k}`);
    }
    if (Array.isArray(v)) v.forEach((item) => walk(item, k));
    else if (v && typeof v === 'object') Object.entries(v).forEach(([key, val]) => walk(val, key));
  };
  walk(cfgParsed.config);
  console.log('✔ Test 27 passed: config resource and redactor expose no secret values.');

  // Test 28 (AB-12): raw evidence resource is metadata-only by default,
  // and the operator allowlist refuses gated tools even with confirm.
  await saveEvidenceFile('mcp-test-net', '127.0.0.1', 'gate_test.txt', 'raw evidence body that must not leak');
  const rawRes = await client.readResource({
    uri: 'vigilante://evidence/mcp-test-net/127.0.0.1/gate_test.txt'
  });
  const rawText = rawRes.contents[0].text;
  if (rawText.includes('must not leak')) {
    throw new Error('raw evidence resource must not return file content by default');
  }
  const rawMeta = JSON.parse(rawText);
  if (rawMeta.redacted !== true || !rawMeta.sha256 || typeof rawMeta.bytes !== 'number') {
    throw new Error(`raw evidence resource must return metadata, got: ${rawText}`);
  }
  process.env.VIGILANTE_MCP_GATED_TOOL_ALLOWLIST = 'isolate_workload';
  try {
    const refused = await client.callTool({
      name: 'export_rakp_hashes',
      arguments: { confirm: true }
    });
    if (!refused.isError || !(refused.content[0]?.text || '').includes('allowlist')) {
      throw new Error('operator allowlist must refuse non-listed gated tools even with confirm: true');
    }
  } finally {
    delete process.env.VIGILANTE_MCP_GATED_TOOL_ALLOWLIST;
  }
  console.log('✔ Test 28 passed: raw evidence is metadata-only; operator allowlist overrides confirm.');

  await client.close();
  console.log('🎉 All Model Context Protocol (MCP) Server tests passed successfully!');
}

runTests().catch((err) => {
  console.error('✖ Test failed:', err);
  process.exit(1);
});
