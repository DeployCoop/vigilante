import {
  buildProcessLineageTree,
  detectAnomalousProcessLineage,
  renderAsciiProcessTree
} from '../src/engine/lineage.js';

async function runTests() {
  console.log('🧪 Testing Kernel-Native eBPF Lineage & Process Tree Engine...');

  const mockEvents = [
    { pid: 1, ppid: 0, comm: 'systemd', args: [] },
    { pid: 100, ppid: 1, comm: 'containerd', args: [] },
    { pid: 200, ppid: 100, comm: 'nginx', args: ['-g', 'daemon off;'], podName: 'ingress-nginx-4b7' },
    { pid: 250, ppid: 200, comm: '/bin/sh', args: ['-i'], podName: 'ingress-nginx-4b7' },
    { pid: 310, ppid: 250, comm: 'curl', args: ['-s', 'http://169.254.169.254/latest/meta-data/'], podName: 'ingress-nginx-4b7' },
    { pid: 400, ppid: 100, comm: 'kubelet', args: [] }
  ];

  // Test 1: Build Process Lineage Tree
  const tree = buildProcessLineageTree(mockEvents);
  if (tree.totalProcesses !== 6) throw new Error(`Expected 6 processes, got: ${tree.totalProcesses}`);
  if (tree.roots.length !== 1) throw new Error(`Expected 1 root process, got: ${tree.roots.length}`);
  console.log(`✔ Test 1 passed: Process lineage tree built with ${tree.totalProcesses} nodes.`);

  // Test 2: Detect Anomalous Process Lineage
  const anomalies = detectAnomalousProcessLineage(tree);
  if (anomalies.length !== 2) throw new Error(`Expected 2 anomalies, got: ${anomalies.length}`);
  const rce = anomalies.find(a => a.type === 'WEB_SERVER_SHELL_SPAWNED');
  const lolbin = anomalies.find(a => a.type === 'LOLBIN_NETWORK_FETCH');
  if (!rce || !lolbin) throw new Error('Missing expected anomaly types');
  if (rce.mitreTechnique !== 'T1059.004' || lolbin.mitreTechnique !== 'T1105') {
    throw new Error('Invalid MITRE ATT&CK technique mapping');
  }
  console.log(`✔ Test 2 passed: Flagged ${anomalies.length} anomalous process executions (RCE shell & LOLBin egress).`);

  // Test 3: Render ASCII Process Tree
  const ascii = renderAsciiProcessTree(tree.roots[0]);
  if (!ascii.includes('systemd') || !ascii.includes('nginx') || !ascii.includes('[ANOMALY]')) {
    throw new Error('Invalid ASCII tree output');
  }
  console.log('✔ Test 3 passed: Rendered interactive ASCII process tree with anomaly markers.');

  // Test 4 (A-12): missing identity defaults to unknown, not fabricated
  const sparse = buildProcessLineageTree([{ pid: 10, ppid: 0, comm: 'worker' }]);
  const sparseNode = sparse.roots[0];
  if (sparseNode.user !== 'unknown') throw new Error(`user default must be unknown, got ${sparseNode.user}`);
  if (sparseNode.podName !== 'unknown') throw new Error(`pod default must be unknown, got ${sparseNode.podName}`);
  if (sparseNode.containerId !== 'unknown') throw new Error(`container default must be unknown, got ${sparseNode.containerId}`);
  if (sparseNode.timestamp !== null) throw new Error('timestamp must not be fabricated');
  console.log('✔ Test 4 passed: lineage identity defaults are unknown.');

  // Test 5 (A-24): PID reuse across containers/time does not merge
  const reuse = buildProcessLineageTree([
    { pid: 100, ppid: 0, comm: 'init-a', containerId: 'c-a', startTime: 1000 },
    { pid: 100, ppid: 0, comm: 'init-b', containerId: 'c-b', startTime: 1000 },
    { pid: 100, ppid: 0, comm: 'init-a2', containerId: 'c-a', startTime: 5000 },
    { pid: 101, ppid: 100, comm: 'child', containerId: 'c-a', startTime: 6000 }
  ]);
  if (reuse.totalProcesses !== 4) throw new Error(`PID reuse must not merge, got ${reuse.totalProcesses} nodes`);
  const child = [...reuse.nodeMap.values()].find(n => n.comm === 'child');
  const parent = reuse.nodeMap.get(child.parentKey);
  if (!parent || parent.comm !== 'init-a2') throw new Error(`child parent must be the later c-a pid 100, got ${parent?.comm}`);
  console.log('✔ Test 5 passed: PID+container+starttime keying separates reused PIDs.');

  // Test 6 (A-24): parent cycles flagged and surfaced, render terminates
  const cyclic = buildProcessLineageTree([
    { pid: 1, ppid: 2, comm: 'a' },
    { pid: 2, ppid: 1, comm: 'b' }
  ]);
  if (!cyclic.hasCycles || cyclic.cycleCount !== 1) throw new Error('cycle must be detected');
  if (![...cyclic.nodeMap.values()].every(n => n.inCycle)) throw new Error('cycle members must be flagged');
  if (cyclic.roots.length < 1) throw new Error('cycle representative must surface as root');
  const cycleAnomalies = detectAnomalousProcessLineage(cyclic);
  if (!cycleAnomalies.some(a => a.type === 'PARENT_CYCLE')) throw new Error('cycle anomaly expected');
  const cycleAscii = renderAsciiProcessTree(cyclic.roots[0]);
  if (!cycleAscii.includes('PARENT CYCLE')) throw new Error('render must flag cycle');
  console.log('✔ Test 6 passed: parent cycles flagged, surfaced, and render-safe.');

  console.log('🎉 ALL 6 PROCESS LINEAGE TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Lineage test failure:', err);
  process.exit(1);
});
