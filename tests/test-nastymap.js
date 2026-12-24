import assert from 'node:assert';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

import {
  parseNmapXml,
  generateTopology,
  compareNmapScans,
  generateHeadlessSvg,
  generateHtmlReport,
  geocodeIp,
  isPrivateIp
} from '../src/engine/nastymap/index.js';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createVigilanteMcpServer } from '../src/mcp/server.js';

console.log('🧪 Testing NastyMap Integration (Parser, Topology, Diff, Exporter, GeoIP & MCP)...');

// Sample XML for testing
const SAMPLE_XML_BASELINE = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -O -traceroute 10.0.1.0/24" start="1700000000" startstr="Mon Nov 15 10:00:00 2026" version="7.94">
  <scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
  <host starttime="1700000001" endtime="1700000010">
    <status state="up" reason="arp-response"/>
    <address addr="10.0.1.1" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Cisco Systems"/>
    <hostnames>
      <hostname name="gateway.vigilante.local" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu Linux">
          <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15" accuracy="98" line="1234"/>
      <osclass type="router" vendor="Linux" osfamily="Linux" accuracy="98"/>
    </os>
    <distance value="1"/>
    <trace port="80" proto="tcp">
      <hop ttl="1" ipaddr="10.0.1.1" rtt="0.45" host="gateway.vigilante.local"/>
    </trace>
    <times srtt="450" rttvar="100" to="100000"/>
  </host>
  <host starttime="1700000001" endtime="1700000010">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.1.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="web.vigilante.local" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache Tomcat" version="9.0.50"/>
        <script id="http-title" output="Vigilante SOC Dashboard"/>
      </port>
    </ports>
    <os>
      <osmatch name="Ubuntu Linux 22.04" accuracy="95"/>
    </os>
  </host>
  <runstats>
    <finished time="1700000010" timestr="Mon Nov 15 10:00:10 2026" elapsed="10.0" summary="Nmap done: 2 IP addresses (2 hosts up)" exit="success"/>
    <hosts up="2" down="0" total="2"/>
  </runstats>
</nmaprun>`;

const SAMPLE_XML_CURRENT = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -O -traceroute 10.0.1.0/24" start="1700000500" startstr="Mon Nov 15 10:08:20 2026" version="7.94">
  <scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
  <host starttime="1700000501" endtime="1700000510">
    <status state="up" reason="arp-response"/>
    <address addr="10.0.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
    </ports>
  </host>
  <host starttime="1700000501" endtime="1700000510">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.1.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache Tomcat" version="9.0.50"/>
      </port>
      <port protocol="tcp" portid="4444">
        <state state="open" reason="syn-ack"/>
        <service name="metasploit" product="Meterpreter Reverse Shell"/>
      </port>
    </ports>
  </host>
  <host starttime="1700000501" endtime="1700000510">
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.1.99" addrtype="ipv4"/>
    <hostnames>
      <hostname name="rogue-imposter.local" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="3389">
        <state state="open"/>
        <service name="ms-wbt-server" product="Microsoft RDP"/>
      </port>
    </ports>
  </host>
  <runstats>
    <finished time="1700000510" timestr="Mon Nov 15 10:08:30 2026" elapsed="10.0" summary="Nmap done: 3 IP addresses (3 hosts up)" exit="success"/>
    <hosts up="3" down="0" total="3"/>
  </runstats>
</nmaprun>`;

// Test 1: Parser
const parsed = parseNmapXml(SAMPLE_XML_BASELINE, 'baseline.xml');
assert.strictEqual(parsed.isValid, true);
assert.strictEqual(parsed.hosts.length, 2);
assert.strictEqual(parsed.hosts[0].ipv4, '10.0.1.1');
assert.strictEqual(parsed.hosts[0].primaryHostname, 'gateway.vigilante.local');
assert.strictEqual(parsed.hosts[0].ports.length, 2);
assert.strictEqual(parsed.hosts[0].ports[0].service.product, 'OpenSSH');
assert.strictEqual(parsed.hosts[0].ports[0].service.cpe[0], 'cpe:/a:openbsd:openssh:8.9p1');
assert.strictEqual(parsed.hosts[0].trace.hops.length, 1);
assert.strictEqual(parsed.hosts[0].osFamily, 'Linux');
console.log('✔ Test 1 passed: parseNmapXml parsed hosts, CPEs, OS matches, and traceroutes.');

// Test 2: GeoIP & Classification
assert.strictEqual(isPrivateIp('10.0.1.1'), true);
assert.strictEqual(isPrivateIp('192.168.1.50'), true);
assert.strictEqual(isPrivateIp('8.8.8.8'), false);

const geoLAN = geocodeIp('10.0.1.1');
assert.strictEqual(geoLAN.isPrivate, true);

const geoGoogle = geocodeIp('8.8.8.8');
assert.strictEqual(geoGoogle.isPrivate, false);
assert.strictEqual(geoGoogle.countryCode, 'USA');
console.log('✔ Test 2 passed: geocodeIp classified private LAN vs public WAN.');

// Test 3: Topology Layout Generator
const topoForce = generateTopology(parsed, { layout: 'force2d', width: 1000, height: 600 });
assert.ok(topoForce.nodes.length >= 3, 'Created scanner origin and host nodes');
assert.ok(topoForce.links.length >= 2, 'Created links between origin and hosts');
assert.strictEqual(topoForce.nodes[0].id, 'scanner-origin');

const topoRadial = generateTopology(parsed, { layout: 'radial' });
assert.strictEqual(topoRadial.nodes.length, topoForce.nodes.length);

const topoTree = generateTopology(parsed, { layout: 'tree' });
assert.strictEqual(topoTree.nodes.length, topoForce.nodes.length);
console.log('✔ Test 3 passed: generateTopology calculated force2d, radial, and tree layouts.');

// Test 4: Headless SVG & HTML Exporter
const svg = generateHeadlessSvg(topoForce, { title: 'Test Topology' });
assert.ok(svg.startsWith('<?xml'));
assert.ok(svg.includes('<svg'));
assert.ok(svg.includes('gateway.vigilante.local'));
assert.ok(svg.includes('10.0.1.1'));

const html = generateHtmlReport(parsed, topoForce);
assert.ok(html.includes('<!DOCTYPE html>'));
assert.ok(html.includes('NastyMap Security Topology Report'));
assert.ok(html.includes('10.0.1.1'));
assert.ok(html.includes('OpenSSH'));
console.log('✔ Test 4 passed: generateHeadlessSvg and generateHtmlReport generated standalone vector & HTML.');

// Test 5: Scan Diffing Engine
const parsedCurrent = parseNmapXml(SAMPLE_XML_CURRENT, 'current.xml');
const diff = compareNmapScans(parsed, parsedCurrent);

assert.strictEqual(diff.summary.hostsAdded, 1, '1 rogue host added (10.0.1.99)');
assert.strictEqual(diff.addedHosts[0].ip, '10.0.1.99');
assert.strictEqual(diff.summary.portsAdded, 2, '2 new ports opened (4444 on .10, 3389 on .99)');
assert.strictEqual(diff.modifiedHosts.length, 2, '2 hosts modified (.10 added port 4444; .1 extrainfo changed)');
assert.ok(diff.modifiedHosts.some((h) => h.ip === '10.0.1.1' && h.portDiffs.some((d) => d.details?.extrainfoChanged)), 'extrainfo change detected (B-42)');
console.log('✔ Test 5 passed: compareNmapScans detected rogue host 10.0.1.99 and new port 4444.');

// Test 6: MCP Integration
const tmpDir = path.join(os.tmpdir(), `vigilante-test-nm-${Date.now().toString(36)}`);
process.env.XDG_CONFIG_HOME = tmpDir;
const nmapsDir = path.join(tmpDir, 'vigilante', 'nmaps');
await fs.mkdir(nmapsDir, { recursive: true });
await fs.writeFile(path.join(nmapsDir, 'baseline.xml'), SAMPLE_XML_BASELINE, 'utf8');
await fs.writeFile(path.join(nmapsDir, 'current.xml'), SAMPLE_XML_CURRENT, 'utf8');

const server = createVigilanteMcpServer();
const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
const client = new Client(
  { name: 'nastymap-test-client', version: '0.1.0' },
  { capabilities: {} }
);

await server.connect(serverTransport);
await client.connect(clientTransport);

try {
  const resList = await client.listResources();
  assert.ok(resList.resources.some(r => r.uri === 'vigilante://topology/svg'), 'vigilante://topology/svg exposed');
  assert.ok(resList.resources.some(r => r.uri === 'vigilante://topology/html'), 'vigilante://topology/html exposed');

  const toolsList = await client.listTools();
  assert.ok(toolsList.tools.some(t => t.name === 'diff_nmap_scans'), 'diff_nmap_scans tool registered');
  assert.ok(toolsList.tools.some(t => t.name === 'generate_topology_map'), 'generate_topology_map tool registered');

  const diffExec = await client.callTool({
    name: 'diff_nmap_scans',
    arguments: {
      baselineScan: 'baseline.xml',
      targetScan: 'current.xml'
    }
  });
  const parsedDiff = JSON.parse(diffExec.content[0].text);
  assert.strictEqual(parsedDiff.summary.hostsAdded, 1);
  assert.strictEqual(parsedDiff.addedHosts[0].ip, '10.0.1.99');

  const topoExec = await client.callTool({
    name: 'generate_topology_map',
    arguments: {
      scanFilename: 'baseline.xml',
      format: 'svg'
    }
  });
  assert.ok(topoExec.content[0].text.includes('<svg'));
  console.log('✔ Test 6 passed: MCP Tools diff_nmap_scans and generate_topology_map executed successfully.');
} finally {
  await client.close();
  await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
}


// Test 7 (sweep4 B-1/15/38/39/40/41/42/52/71/73/74): exporter XSS,
// geo honesty, topology hypothetical links + dossier redaction, parser
// completeness/heuristic, diff protocol keying.
{
  const evilScan = {
    args: 'nmap --script-args user=admin,pass=hunter2 -sV 10.0.0.1',
    target: '10.0.0.1', startstr: 'now', version: '7.94', filename: 'x.xml',
    hosts: [{
      ipv4: '10.0.0.1', primaryHostname: '<script>alert(1)</script>', isUp: true,
      status: { state: 'up' }, primaryOs: 'Linux', openPortsCount: 1, vulnerabilitiesCount: 1,
      ports: [{ portid: 80, protocol: 'tcp', state: 'open', service: { product: '"><svg onload=alert(2)>', version: '1' } }]
    }]
  };
  const evilGraph = { nodes: [{ id: 'a', label: '<script>alert(3)</script>', ip: '10.0.0.1', x: 1, y: 2, radius: 10, color: 'red;}</style><script>alert(4)</script>', riskScore: 'x', riskTier: '<b>CRITICAL</b>' }], links: [], subnets: [] };
  const html = generateHtmlReport(evilScan, evilGraph);
  assert.ok(!html.includes('<script>alert'), 'B-1: script payload must be escaped in HTML');
  assert.ok(html.includes('&lt;script&gt;alert(1)'), 'B-1: hostname escaped');
  assert.ok(!html.includes('hunter2'), 'B-52: script-args credentials redacted');
  const svg = generateHeadlessSvg(evilGraph, { title: '<script>alert(5)</script>' });
  assert.ok(!svg.includes('<script>alert'), 'B-1: script payload must be escaped in SVG');
  assert.ok(!svg.includes('undefined'), 'B-74: no undefined numerics in SVG');
  assert.ok(generateHeadlessSvg(null).includes('<svg'), 'B-74: null graph does not throw');
  assert.ok(generateHtmlReport(null, null).includes('<!DOCTYPE html>'), 'B-74: null scan does not throw');

  const geoUnknown = geocodeIp('203.0.113.7');
  assert.strictEqual(geoUnknown.isPrivate, true, 'B-71: TEST-NET-3 is non-public');
  const geoPub = geocodeIp('198.51.100.9');
  assert.strictEqual(geoPub.lat, null, 'B-15: no invented coordinates');
  assert.strictEqual(isPrivateIp('100.64.1.1'), true, 'B-71: CGNAT private');
  assert.strictEqual(isPrivateIp('FE80::1'), true, 'B-71: uppercase link-local');
  assert.strictEqual(isPrivateIp('::ffff:10.0.0.1'), true, 'B-71: v4-mapped private');
  assert.strictEqual(isPrivateIp('127.0.0.2'), true, 'B-71: 127/8 loopback');

  const topo = generateTopology({ hosts: [
    { ipv4: '10.0.0.1', status: { state: 'up' }, ports: [{ portid: 445, protocol: 'tcp', state: 'open' }] },
    { ipv4: '10.0.0.2', status: { state: 'up' }, ports: [{ portid: 22, protocol: 'tcp', state: 'open' }] },
    { ipv4: '10.0.0.2', status: { state: 'up' }, ports: [] },
    { ipv4: 'scanner-origin', status: { state: 'up' }, ports: [] }
  ] }, { dossiers: { '10.0.0.1': { riskScore: 90, riskTier: 'CRITICAL', secret: 'DO-NOT-LEAK' } } });
  const lat = topo.links.filter((l) => l.type === 'potential-lateral-exposure');
  assert.ok(lat.length >= 1 && lat.every((l) => l.synthetic === true && /hypothetical/.test(l.label)), 'B-38: lateral links hypothetical/synthetic');
  assert.ok(!JSON.stringify(topo).includes('DO-NOT-LEAK'), 'B-39: raw dossier must not ride into graph');
  assert.strictEqual(topo.nodes.find((n) => n.ip === '10.0.0.1').riskTier, 'CRITICAL');
  assert.strictEqual(new Set(topo.nodes.map((n) => n.id)).size, topo.nodes.length, 'B-73: node ids unique despite duplicate IP / scanner-origin host');

  const truncated = parseNmapXml('<?xml version="1.0"?><nmaprun args="nmap -oX out.xml 10.0.0.1"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>');
  assert.strictEqual(truncated.complete, false, 'B-40: truncated scan not complete');
  assert.strictEqual(truncated.runStats.finished.exit, 'unknown', 'B-40: truncated scan exit unknown, not success');
  assert.strictEqual(truncated.target, '10.0.0.1', 'B-72: target skips -oX value');
  const entity = parseNmapXml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "xxxxxxxxxx">]><nmaprun></nmaprun>');
  assert.strictEqual(entity.isValid, false, 'B-40: ENTITY declarations refused');
  const vulnXml = parseNmapXml(`<?xml version="1.0"?><nmaprun args="nmap 10.0.0.1"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="445"><state state="open"/><script id="smb-vuln-ms17-010" output="State: NOT VULNERABLE"/></port><port protocol="tcp" portid="80"><state state="open"/><script id="http-vuln-cve2011-3192" output="VULNERABLE: CVE-2011-3192"/></port></ports><hostscript><script id="host-vuln-check" output="123"/></hostscript></host><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`);
  assert.strictEqual(vulnXml.hosts[0].vulnerabilitiesCount, 1, 'B-41: NOT VULNERABLE does not count; numeric output does not crash');
  assert.strictEqual(vulnXml.hosts[0].vulnerabilitiesHeuristic, true);
  assert.strictEqual(vulnXml.complete, true);

  const protoDiff = compareNmapScans(
    { hosts: [{ ipv4: '10.0.0.1', ports: [{ portid: 53, protocol: 'tcp', state: 'open' }] }] },
    { hosts: [{ ipv4: '10.0.0.1', ports: [{ portid: 53, protocol: 'udp', state: 'open' }] }] }
  );
  assert.strictEqual(protoDiff.summary.portsAdded, 1, 'B-42: 53/udp is an added port');
  assert.strictEqual(protoDiff.summary.portsRemoved, 1, 'B-42: 53/tcp is a removed port');
  console.log('✔ Test 7 passed: sweep4 nastymap regressions (B-1/15/38/39/40/41/42/52/71/73/74).');
}

console.log('\n🎉 All NastyMap Integration & Swapped Render tests passed successfully!\n');
