import assert from 'node:assert';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { load as yamlLoad } from 'js-yaml';

const execFileAsync = promisify(execFile);
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

import { globalModuleRegistry } from '../src/modules/registry.js';
import { ArtexModule } from '../src/modules/artex/index.js';
import { getDomainHosts } from '../src/engine/hosts.js';
import { resolveChartValuesArgs } from '../src/engine/helm.js';
import { createVigilanteMcpServer } from '../src/mcp/server.js';
import {
  validateArtexUrl,
  checkArtexConnection,
  listArtexProjects,
  listArtexCampaigns,
  createArtexCampaign,
  getArtexFindings,
  readArtexCache,
  saveArtexArtifact
} from '../src/engine/artex.js';

async function runTests() {
  console.log('🧪 Testing ARTEX Module, Engine, Security Invariants, and MCP Integration...');
  const prevXdg = process.env.XDG_CONFIG_HOME;
  const tmpXdg = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-artex-test-'));
  process.env.XDG_CONFIG_HOME = tmpXdg;

  let server;
  try {
    // 1. Module metadata, registry, hosts, endpoints, runtime info
    const mod = new ArtexModule();
    assert.strictEqual(mod.id, 'artex');
    assert.strictEqual(mod.namespace, 'artex');
    assert.strictEqual(mod.tlsSecretName, 'artex-tls');
    assert.ok(globalModuleRegistry.get('artex'), 'artex must be registered in globalModuleRegistry');

    const hosts = getDomainHosts({ domain: 'vigilante.local' });
    assert.ok(hosts.includes('artex.vigilante.local'), 'getDomainHosts must include artex.vigilante.local');

    const eps = await mod.getEndpoints({ domain: 'vigilante.local', namespace: 'artex' });
    assert.strictEqual(eps[0].url, 'https://artex.vigilante.local');
    assert.strictEqual(eps[1].url, 'artex-proxy.artex.svc.cluster.local:8788');

    const runtime = mod.getRuntimeInfo();
    assert.strictEqual(runtime.consolePort, 8787);
    assert.strictEqual(runtime.proxyPort, 8788);
    console.log('✔ Test 1 passed: ArtexModule metadata, registry, hosts, and endpoints.');

    // 2. Helm chart structure & resolveChartValuesArgs
    const chartDir = path.resolve('packages/vigilante_lib/src/modules/artex/charts/artex');
    const chartYaml = yamlLoad(await fs.readFile(path.join(chartDir, 'Chart.yaml'), 'utf8'));
    assert.strictEqual(chartYaml.name, 'artex');

    const valuesYaml = yamlLoad(await fs.readFile(path.join(chartDir, 'values.yaml'), 'utf8'));
    assert.strictEqual(valuesYaml.service.consolePort, 8787);
    assert.strictEqual(valuesYaml.service.proxyPort, 8788);

    // V04: SA/automount/securityContext/probes wired; proxy ClusterIP-only.
    const tpl = async (n) => fs.readFile(path.join(chartDir, 'templates', n), 'utf8');
    for (const n of ['deployment.yaml', 'postgres.yaml']) {
      const body = await tpl(n);
      assert.ok(body.includes('serviceAccountName:'), `${n} must set serviceAccountName`);
      assert.ok(body.includes('automountServiceAccountToken: false'), `${n} must disable token automount`);
      assert.ok(body.includes('allowPrivilegeEscalation: false'), `${n} must set securityContext`);
      assert.ok(body.includes('readinessProbe:'), `${n} must define probes`);
    }
    const svc = await tpl('service.yaml');
    assert.ok(svc.includes('-proxy'), 'proxy must be a separate Service');
    assert.ok(/type: ClusterIP\s*\n\s*ports:\s*\n\s*- name: proxy/.test(svc), 'proxy Service must be ClusterIP-only');
    const netpol = await tpl('networkpolicy.yaml');
    assert.ok(netpol.includes('169.254.0.0/16'), 'NetworkPolicy must exclude metadata range');
    // FG-10: 0.0.0.0/8 excluded too (rebind-to-0.0.0.0 loopback alias).
    assert.ok(netpol.includes('- 0.0.0.0/8'), 'NetworkPolicy must exclude 0.0.0.0/8');
    // FG-10: chart supports operator hostAliases pinning in the pod spec.
    const deployment = await tpl('deployment.yaml');
    assert.ok(deployment.includes('hostAliases:'), 'Deployment must render hostAliases when set');
    assert.ok(deployment.includes('.Values.hostAliases'), 'Deployment hostAliases must come from values');

    const defaultValuesPath = path.resolve('packages/vigilante_lib/src/modules/artex/values/artex.yaml');
    const args = await resolveChartValuesArgs({
      moduleId: 'artex',
      chartName: 'artex',
      defaultValuesPath,
      domain: 'pentest.local',
      tlsSecretName: 'artex-tls',
      namespace: 'artex'
    });
    assert.ok(args.includes('-f'));
    const renderedPath = args[args.indexOf('-f') + 1];
    const rendered = await fs.readFile(renderedPath, 'utf8');
    assert.ok(rendered.includes('artex.pentest.local'));

    try {
      const { stdout: renderedDefault } = await execFileAsync('helm', [
        'template', 'artex', chartDir,
        '--set', 'secrets.postgresPassword=testpass',
        '--set', 'secrets.runnerToken=testtoken'
      ]);
      // FG-10: no hostAliases by default; netpol exclusions rendered.
      assert.ok(!renderedDefault.includes('hostAliases:'), 'hostAliases must be absent by default');
      assert.ok(renderedDefault.includes('- 0.0.0.0/8'), 'rendered NetworkPolicy must exclude 0.0.0.0/8');
      assert.ok(renderedDefault.includes('- 169.254.0.0/16'), 'rendered NetworkPolicy must exclude metadata range');
      // FG-10: operator pin renders into the pod spec verbatim.
      const { stdout: renderedPinned } = await execFileAsync('helm', [
        'template', 'artex', chartDir,
        '--set', 'secrets.postgresPassword=testpass',
        '--set', 'secrets.runnerToken=testtoken',
        '--set-json', 'hostAliases=[{"ip":"203.0.113.10","hostnames":["target.example.com"]}]'
      ]);
      assert.ok(renderedPinned.includes('hostAliases:'), 'pinned render must include hostAliases');
      assert.ok(renderedPinned.includes('ip: 203.0.113.10'), 'pinned render must include the pinned IP');
      assert.ok(renderedPinned.includes('- target.example.com'), 'pinned render must include the pinned hostname');
      console.log('✔ Test 2 passed: Helm chart YAML and helm template rendering.');
    } catch (err) {
      if (err.code === 'ENOENT') {
        // FG-7: a skip must never read as a pass in CI. GitHub-hosted
        // runners preinstall helm, so a missing binary there (or when
        // VIGILANTE_REQUIRE_HELM=1 is set explicitly) is a failure.
        if (process.env.CI || process.env.VIGILANTE_REQUIRE_HELM === '1') {
          throw new Error('helm binary required in CI (FG-7) but not found; ARTEX chart render unverified');
        }
        console.log('⚠ Test 2 SKIPPED (not passed): helm binary not present, template rendering unverified.');
      } else {
        throw err;
      }
    }

    // 3. URL transport security & path containment
    assert.throws(
      () => validateArtexUrl('http://artex.example.com:8787', { hasToken: true }),
      /plaintext http/i
    );
    assert.strictEqual(validateArtexUrl('http://127.0.0.1:8787/', { hasToken: true }), 'http://127.0.0.1:8787');
    await assert.rejects(
      () => saveArtexArtifact('../escape.json', { bad: true }),
      /Invalid ARTEX artifact filename|Path traversal/i
    );
    console.log('✔ Test 3 passed: Transport security and path containment enforced.');

    // 4. Mock ARTEX HTTP server + engine CRUD + cache sync
    const createdCampaigns = [];
    server = http.createServer((req, res) => {
      if (req.url === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', version: '0.7.1' }));
        return;
      }
      if (req.url === '/api/projects') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ projects: [{ id: 'proj-1', name: 'Core Web' }] }));
        return;
      }
      if (req.url === '/api/campaigns' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ campaigns: createdCampaigns }));
        return;
      }
      if (req.url === '/api/campaigns' && req.method === 'POST') {
        let body = '';
        req.on('data', (chunk) => { body += chunk; });
        req.on('end', () => {
          const parsed = JSON.parse(body);
          const camp = { id: 'camp-1', status: 'queued', ...parsed };
          createdCampaigns.push(camp);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ campaign: camp }));
        });
        return;
      }
      if (req.url?.startsWith('/api/findings')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          findings: [
            {
              id: 'find-1',
              title: 'SQL Injection in /search',
              severity: 'HIGH',
              target: 'http://127.0.0.1:8080/search',
              cwe: 'CWE-89',
              campaignId: 'camp-1'
            }
          ]
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    const conn = await checkArtexConnection({ url: baseUrl, token: 'test-token' });
    assert.strictEqual(conn.connected, true);
    assert.strictEqual(conn.version, '0.7.1');

    const projRes = await listArtexProjects({ url: baseUrl });
    assert.strictEqual(projRes.total, 1);

    const created = await createArtexCampaign(
      { name: 'smoke-test', target: 'http://127.0.0.1:8080', maxTurns: 10 },
      { url: baseUrl, token: 'test-token' }
    );
    assert.strictEqual(created.id, 'camp-1');
    assert.strictEqual(created.approvalMode, 'human-in-the-loop');

    const campRes = await listArtexCampaigns({ url: baseUrl });
    assert.strictEqual(campRes.total, 1);

    const findRes = await getArtexFindings({ campaignId: 'camp-1', sync: true }, { url: baseUrl });
    assert.strictEqual(findRes.count, 1);
    assert.strictEqual(findRes.findings[0].severity, 'high');
    assert.strictEqual(findRes.synthetic, false);
    assert.strictEqual(findRes.runner, 'artex');
    // V05: a filtered sync must not overwrite the full findings cache.
    assert.strictEqual(findRes.cacheWritten, false);
    const syncRes = await getArtexFindings({ sync: true }, { url: baseUrl });
    assert.strictEqual(syncRes.cacheWritten, true);

    const cached = readArtexCache();
    assert.strictEqual(cached.count, 1);
    console.log('✔ Test 4 passed: ARTEX HTTP client, campaign creation, and findings cache.');

    // 5. D19 synthetic marking when offline fallback is enabled
    const offline = await getArtexFindings(
      { allowSyntheticFallback: true },
      { url: 'http://127.0.0.1:1', timeoutMs: 250 }
    );
    assert.strictEqual(offline.synthetic, true);
    assert.strictEqual(offline.runner, 'none');
    console.log('✔ Test 5 passed: Offline fallback includes D19 synthetic=true and runner=none.');

    // 6. MCP server resources, tools, and R02 destructive gate
    const mcpServer = createVigilanteMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await mcpServer.connect(serverTransport);
    const client = new Client({ name: 'artex-test-client', version: '0.1.0' }, { capabilities: {} });
    await client.connect(clientTransport);

    const { resources } = await client.listResources();
    assert.ok(resources.some((r) => r.uri === 'vigilante://artex/status'));
    assert.ok(resources.some((r) => r.uri === 'vigilante://artex/findings'));

    const statusRes = await client.readResource({ uri: 'vigilante://artex/status' });
    assert.ok(statusRes.contents[0].text.includes('artex'));

    const { tools } = await client.listTools();
    for (const name of ['artex_status', 'artex_list_projects', 'artex_list_campaigns', 'artex_get_findings', 'artex_start_campaign']) {
      assert.ok(tools.some((t) => t.name === name), `Missing MCP tool ${name}`);
    }

    const noConfirm = await client.callTool({
      name: 'artex_start_campaign',
      arguments: { name: 'gate-check', target: 'http://127.0.0.1:8080' }
    });
    assert.strictEqual(noConfirm.isError, true);
    assert.ok(noConfirm.content[0].text.includes('confirm: true'));

    // V19: real LDAP sync is confirm-gated; dryRun is exempt (not called
    // here, it would touch cluster config).
    const syncGate = await client.callTool({ name: 'vigil_sync_ldap_users', arguments: {} });
    assert.strictEqual(syncGate.isError, true);
    assert.ok(syncGate.content[0].text.includes('confirm: true'));

    // V11: MCP findings sync/full-evidence require confirm.
    const findingsGate = await client.callTool({
      name: 'artex_get_findings', arguments: { sync: true }
    });
    assert.strictEqual(findingsGate.isError, true);
    await client.close();
    console.log('✔ Test 6 passed: MCP resources, tools, and artex_start_campaign confirm gate.');

    // 7. FG-10 DNS TOCTOU: checked name->IP mapping is returned as
    // resolvedHosts; wildcard scope is explicitly unpinned; metadata
    // resolution and resolution failure still fail closed.
    const publicLookup = async () => [{ address: '203.0.113.10', family: 4 }];
    const hostCamp = await createArtexCampaign(
      { name: 'fg10-host', target: 'https://target.example.com/app', scope: ['target.example.com'] },
      { url: baseUrl, token: 'test-token', allowedTargets: ['target.example.com'], dnsLookup: publicLookup }
    );
    assert.deepStrictEqual(hostCamp.resolvedHosts,
      [{ host: 'target.example.com', addresses: ['203.0.113.10'] }]);

    const wildCamp = await createArtexCampaign(
      { name: 'fg10-wild', target: 'https://sub.example.com/', scope: ['*.example.com'] },
      { url: baseUrl, token: 'test-token', allowedTargets: ['*.example.com'], dnsLookup: publicLookup }
    );
    const wildEntry = wildCamp.resolvedHosts.find((e) => e.host === '*.example.com');
    assert.ok(wildEntry && wildEntry.wildcard === true && wildEntry.addresses.length === 0,
      'wildcard scope must be recorded explicitly as unpinned');
    assert.ok(wildCamp.resolvedHosts.some((e) => e.host === 'sub.example.com'
      && e.addresses.includes('203.0.113.10')), 'concrete target host must carry its checked addresses');

    // Rebinding to metadata at check time: refused, nothing launched.
    await assert.rejects(
      () => createArtexCampaign(
        { name: 'fg10-meta', target: 'https://target.example.com/', scope: ['target.example.com'] },
        { url: baseUrl, allowedTargets: ['target.example.com'],
          dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }] }),
      /blocked metadata\/link-local/);
    // Mixed answer with one blocked address: refused.
    await assert.rejects(
      () => createArtexCampaign(
        { name: 'fg10-mixed', target: 'https://target.example.com/', scope: ['target.example.com'] },
        { url: baseUrl, allowedTargets: ['target.example.com'],
          dnsLookup: async () => [{ address: '203.0.113.10', family: 4 }, { address: '0.0.0.0', family: 4 }] }),
      /blocked metadata\/link-local/);
    // Resolution failure: fail closed.
    await assert.rejects(
      () => createArtexCampaign(
        { name: 'fg10-nx', target: 'https://target.example.com/', scope: ['target.example.com'] },
        { url: baseUrl, allowedTargets: ['target.example.com'],
          dnsLookup: async () => { const e = new Error('nope'); e.code = 'ENOTFOUND'; throw e; } }),
      /could not be resolved/);
    // IP-literal campaign: no resolvedHosts noise (unchanged shape).
    const ipCamp = await createArtexCampaign(
      { name: 'fg10-ip', target: 'http://127.0.0.1:8080' },
      { url: baseUrl, token: 'test-token' }
    );
    assert.strictEqual(ipCamp.resolvedHosts, undefined);
    console.log('✔ Test 7 passed: FG-10 checked resolutions returned, wildcard unpinned, metadata/failure fail closed.');
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (prevXdg === undefined) {
      delete process.env.XDG_CONFIG_HOME;
    } else {
      process.env.XDG_CONFIG_HOME = prevXdg;
    }
    await fs.rm(tmpXdg, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('❌ Test failed:', err);
  process.exit(1);
});
