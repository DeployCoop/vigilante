import assert from 'node:assert';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
import {
  detectK3sAvailability,
  resolveKubeContext,
  getClusterContext,
  getClusterContextArgs,
  createCluster,
  deleteCluster,
  listClusters,
  createK3sCluster,
  createK3dCluster,
  getClusterInfo,
  K3D_NODE_IMAGE,
  KUBECTL_TIMEOUT_MS
} from '../packages/vigilante_lib/src/engine/cluster.js';
import { checkPrereqs } from '../packages/vigilante_lib/src/engine/prereqs.js';
import {
  saveInstanceMetadata,
  loadInstanceMetadata,
  listInstances,
  deleteInstance
} from '../packages/vigilante_lib/src/engine/instances.js';

// Fake kubectl/k3d binaries for the M1/M2/M3 tests. The kubectl script
// dispatches on argv and reads its behavior from FAKE_* env vars:
//   FAKE_CONTEXTS        newline-separated names for `config get-contexts -o name`
//   FAKE_CURRENT_CONTEXT value for `config current-context`
//   FAKE_NODES_JSON      JSON for `get nodes ... -o json`
//   FAKE_WAIT_OK=1       `kubectl wait` succeeds (otherwise fails)
//   FAKE_READY_OK=1      /readyz returns ok and `get namespaces` lists default
const FAKE_KUBECTL_SCRIPT = `#!/bin/sh
case "$*" in
  "config get-contexts"*) printf '%s\\n' "$FAKE_CONTEXTS" ;;
  "config current-context"*) printf '%s\\n' "$FAKE_CURRENT_CONTEXT" ;;
  "config use-context"*) exit 0 ;;
  "wait --for=condition=Ready"*) if [ "$FAKE_WAIT_OK" = "1" ]; then exit 0; else exit 1; fi ;;
  "--context "*" wait --for=condition=Ready"*) if [ "$FAKE_WAIT_OK" = "1" ]; then exit 0; else exit 1; fi ;;
  "get --raw /readyz"*) if [ "$FAKE_READY_OK" = "1" ]; then printf 'ok'; else exit 1; fi ;;
  "--context "*" get --raw /readyz"*) if [ "$FAKE_READY_OK" = "1" ]; then printf 'ok'; else exit 1; fi ;;
  "get namespaces"*) if [ "$FAKE_READY_OK" = "1" ]; then printf 'NAME\\ndefault\\n'; else exit 1; fi ;;
  "--context "*" get namespaces"*) if [ "$FAKE_READY_OK" = "1" ]; then printf 'NAME\\ndefault\\n'; else exit 1; fi ;;
  "get nodes"*) printf '%s' "$FAKE_NODES_JSON" ;;
  "--context "*" get nodes"*) printf '%s' "$FAKE_NODES_JSON" ;;
  *) exit 1 ;;
esac
`;

const FAKE_KUBECTL_FAILING = `#!/bin/sh
exit 1
`;

const FAKE_K3D_SCRIPT = `#!/bin/sh
case "$*" in
  "cluster list -o json") printf '[]' ;;
  "cluster create"*) exit 0 ;;
  "cluster start"*) exit 0 ;;
  *) exit 1 ;;
esac
`;

// One k3s node, as `kubectl get nodes -o json` would return it.
const FAKE_K3S_NODES_JSON = JSON.stringify({ items: [{
  metadata: { name: 'node1', labels: { 'node-role.kubernetes.io/control-plane': '' } },
  status: {
    conditions: [{ type: 'Ready', status: 'True' }],
    nodeInfo: { kubeletVersion: 'v1.32.3+k3s1' }
  }
}] });

// Run fn with fake kubectl/k3d binaries first on PATH and the given
// FAKE_* env vars set. KUBECONFIG and VIGILANTE_CLUSTER_NAME are cleared
// for the duration (a stale value would change resolution) and PATH/env
// are restored afterwards.
async function withFakeBinaries({ kubectl = null, k3d = null, env = {} }, fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-fake-bin-'));
  const origPath = process.env.PATH;
  const savedEnv = {};
  for (const key of Object.keys(env)) {
    savedEnv[key] = process.env[key];
    if (env[key] === undefined) delete process.env[key];
    else process.env[key] = env[key];
  }
  const savedKubeconfig = process.env.KUBECONFIG;
  delete process.env.KUBECONFIG;
  const savedClusterName = process.env.VIGILANTE_CLUSTER_NAME;
  delete process.env.VIGILANTE_CLUSTER_NAME;
  try {
    if (kubectl) {
      const p = path.join(dir, 'kubectl');
      await fs.writeFile(p, kubectl, 'utf8');
      await fs.chmod(p, 0o755);
    }
    if (k3d) {
      const p = path.join(dir, 'k3d');
      await fs.writeFile(p, k3d, 'utf8');
      await fs.chmod(p, 0o755);
    }
    process.env.PATH = `${dir}:${origPath}`;
    return await fn();
  } finally {
    process.env.PATH = origPath;
    for (const key of Object.keys(env)) {
      if (savedEnv[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnv[key];
    }
    if (savedKubeconfig === undefined) delete process.env.KUBECONFIG;
    else process.env.KUBECONFIG = savedKubeconfig;
    if (savedClusterName === undefined) delete process.env.VIGILANTE_CLUSTER_NAME;
    else process.env.VIGILANTE_CLUSTER_NAME = savedClusterName;
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function run() {
  console.log('🧪 Testing K3S / K3D Cluster Provider Engine...');

  // Test 1: detectK3sAvailability schema
  const detection = await detectK3sAvailability();
  assert(typeof detection === 'object', 'detectK3sAvailability should return an object');
  assert(typeof detection.available === 'boolean', 'available must be boolean');
  assert(typeof detection.hasK3sBinary === 'boolean', 'hasK3sBinary must be boolean');
  assert(typeof detection.hasK3sKubeconfig === 'boolean', 'hasK3sKubeconfig must be boolean');
  assert(typeof detection.serviceActive === 'boolean', 'serviceActive must be boolean');
  assert(typeof detection.kubectlK3sConnected === 'boolean', 'kubectlK3sConnected must be boolean');
  console.log(`✔ Test 1 passed: detectK3sAvailability returned valid detection state (available: ${detection.available}).`);

  // Test 2: getClusterContext string resolver — the SYNC constructor
  // (no kubectl lookup). E3: the provider must be explicit; there is
  // no silent 'k3s' default (a caller that omits it on a k3d
  // deployment used to get a k3s context name). Omitted/null/invalid
  // providers throw — auto-detection is resolveKubeContext's job.
  assert.strictEqual(getClusterContext('prod-soc', 'k3s'), 'k3s-prod-soc');
  assert.strictEqual(getClusterContext('prod-soc', 'k3d'), 'k3d-prod-soc');
  assert.throws(() => getClusterContext('prod-soc'), /provider must be explicitly 'k3s' or 'k3d'/);
  assert.throws(() => getClusterContext('prod-soc', null), /provider must be explicitly 'k3s' or 'k3d'/);
  assert.throws(() => getClusterContext('prod-soc', 'minikube'), /provider must be explicitly 'k3s' or 'k3d'/);
  console.log('✔ Test 2 passed: getClusterContext formats per explicit provider and throws without one.');

  // Test 3: resolveKubeContext — M2: a failed lookup must throw, never
  // silently fall back to 'default' (or 'k3d-<name>'). With a kubectl
  // that answers, resolution follows the documented precedence.
  {
    // A kubectl that fails outright: lookup fails -> throws, for every
    // provider shape (deterministic; does not depend on whether the host
    // happens to have a kubectl binary).
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_FAILING }, async () => {
      await assert.rejects(resolveKubeContext('vigilante-dev', 'k3d'), /Unable to resolve kubectl context/);
      await assert.rejects(resolveKubeContext('vigilante-dev', 'k3s'), /Unable to resolve kubectl context/);
      await assert.rejects(resolveKubeContext('vigilante-dev', null), /Unable to resolve kubectl context/);
    });

    // Fake kubectl with a context list: precedence is honored.
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3d-vigilante-dev\ndefault',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, async () => {
      assert.strictEqual(await resolveKubeContext('vigilante-dev', 'k3d'), 'k3d-vigilante-dev');
      assert.strictEqual(await resolveKubeContext('vigilante-dev', null), 'k3d-vigilante-dev');
    });
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3s-my-cluster\nk3s\ndefault',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, async () => {
      assert.strictEqual(await resolveKubeContext('my-cluster', 'k3s'), 'k3s-my-cluster');
      // AB-15: bare generic contexts ('k3s'/'default') resolve only for
      // the host cluster itself — a named non-host cluster never falls
      // back to them (the PR's stated "refuses bare-generic contexts").
      await assert.rejects(resolveKubeContext('other', 'k3s'), /No kubectl context found/);
      assert.strictEqual(await resolveKubeContext('axonwall-k3s', 'k3s'), 'k3s');
    });
    // E2/E3: a readable kubeconfig whose only context is 'default'
    // does NOT resolve a named k3s cluster — 'default' is accepted
    // only for the host k3s single-cluster kubeconfig
    // (/etc/rancher/k3s/k3s.yaml, not in effect here), never guessed
    // from a general kubeconfig.
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'default',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, async () => {
      await assert.rejects(resolveKubeContext('other', 'k3s'), /No kubectl context found/);
      await assert.rejects(resolveKubeContext('other', null), /No kubectl context found/);
    });
    console.log('✔ Test 3 passed: resolveKubeContext throws on lookup failure and resolves real contexts by precedence.');
  }

  // Test 4: getClusterContextArgs — M2: same rule as
  // resolveKubeContext (throw on lookup failure, real context argv
  // when kubectl answers).
  {
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_FAILING }, async () => {
      await assert.rejects(getClusterContextArgs('vigilante-dev', 'k3d'), /Unable to resolve kubectl context/);
      await assert.rejects(getClusterContextArgs('vigilante-dev', 'k3s'), /Unable to resolve kubectl context/);
      await assert.rejects(getClusterContextArgs('vigilante-dev', null), /Unable to resolve kubectl context/);
    });
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3d-vigilante-dev\ndefault',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, async () => {
      assert.deepStrictEqual(await getClusterContextArgs('vigilante-dev', 'k3d'), ['--context', 'k3d-vigilante-dev']);
      assert.deepStrictEqual(await getClusterContextArgs('vigilante-dev', null), ['--context', 'k3d-vigilante-dev']);
    });
    await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3s\ndefault',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, async () => {
      // AB-15: bare 'k3s' is not a fallback for an arbitrary named cluster.
      await assert.rejects(getClusterContextArgs('any', 'k3s'), /No kubectl context found/);
      assert.deepStrictEqual(await getClusterContextArgs('axonwall-k3s', 'k3s'), ['--context', 'k3s']);
    });
    console.log('✔ Test 4 passed: getClusterContextArgs throws on lookup failure and returns real context argv.');
  }

  // Test 5: checkPrereqs ignores docker and k3d when provider === 'k3s'
  const k3sPrereqs = await checkPrereqs({ provider: 'k3s' });
  const hasDockerInK3s = k3sPrereqs.tools.some(t => t.id === 'docker');
  const hasK3dInK3s = k3sPrereqs.tools.some(t => t.id === 'k3d');
  const hasK3sInK3s = k3sPrereqs.tools.some(t => t.id === 'k3s');
  assert(!hasDockerInK3s, 'Docker should not be a prerequisite for k3s provider');
  assert(!hasK3dInK3s, 'k3d should not be a prerequisite for k3s provider');
  assert(hasK3sInK3s, 'k3s tool should be checked when provider is k3s');
  console.log('✔ Test 5 passed: checkPrereqs({ provider: "k3s" }) filters out Docker and k3d requirements.');

  // Test 6: Instance metadata with provider: 'k3s'
  const testDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-k3s-test-'));
  const originalConfigHome = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = testDir;

  try {
    await saveInstanceMetadata('k3s-edge', {
      clusterName: 'edge-cluster',
      provider: 'k3s',
      domain: 'edge.local',
      ip: '10.0.0.15'
    });

    const meta = await loadInstanceMetadata('k3s-edge');
    assert.strictEqual(meta.provider, 'k3s', 'Instance metadata must preserve provider');
    assert.strictEqual(meta.clusterName, 'edge-cluster');

    const instances = await listInstances();
    const found = instances.find(i => i.instanceName === 'k3s-edge');
    assert(found, 'listInstances must find saved k3s instance');
    assert.strictEqual(found.provider, 'k3s', 'listInstances entry must have provider: k3s');

    await deleteInstance('k3s-edge', { deleteCluster: false });
    const afterDelete = await listInstances();
    assert(!afterDelete.some(i => i.instanceName === 'k3s-edge'), 'Instance deleted cleanly');
    console.log('✔ Test 6 passed: Instance engine correctly persists, lists, and manages provider: "k3s".');
  } finally {
    process.env.XDG_CONFIG_HOME = originalConfigHome;
    await fs.rm(testDir, { recursive: true, force: true });
  }

  // Test 7: deleteCluster for non-existent k3s cluster returns
  // not_found (H2). This used to assert status 'deleted', pinning the
  // no-op: deleteK3sCluster returned 'deleted' without deleting
  // anything, and deleteInstance reported the ghost cluster destroyed.
  const delRes = await deleteCluster('non-existent-cluster', { provider: 'k3s' });
  assert.strictEqual(delRes.provider, 'k3s');
  assert.strictEqual(delRes.status, 'not_found');
  console.log('✔ Test 7 passed: deleteCluster with provider: "k3s" reports a non-existent cluster as not_found.');

  // Test 8: R54 — servers/agents are validated before any subprocess
  // runs (they used to be passed via String() with no validation).
  for (const [badOpts, label] of [
    [{ servers: 0 }, 'servers 0'],
    [{ servers: 11 }, 'servers 11'],
    [{ servers: 1.5 }, 'servers 1.5'],
    [{ servers: '2' }, 'servers "2"'],
    [{ agents: -1 }, 'agents -1'],
    [{ agents: 11 }, 'agents 11'],
    [{ agents: 0.5 }, 'agents 0.5']
  ]) {
    let err = null;
    try {
      await createK3dCluster('test-cluster', badOpts);
    } catch (e) {
      err = e;
    }
    assert.ok(err, `createK3dCluster must reject ${label}`);
    assert.ok(err.message.includes('Invalid'), `Expected an Invalid-count error for ${label}, got: ${err.message}`);
  }
  console.log('✔ Test 8 passed: createK3dCluster rejects non-integer/out-of-range servers and agents.');

  // Test 9: R54 — every execa call in cluster.js carries a timeout so a
  // wedged subprocess can never hang the CLI. (The kill behavior itself
  // is proven by test-k8s.js Test 4's execa timeout; this pins the
  // option at every call site, including future ones.) The context
  // resolution execa calls live in k8s.js now, so scan both modules.
  assert.strictEqual(KUBECTL_TIMEOUT_MS, 30000);
  let execaCount = 0;
  for (const mod of ['cluster.js', 'k8s.js']) {
    const src = await fs.readFile(
      path.join(__dirname, '..', 'packages', 'vigilante_lib', 'src', 'engine', mod), 'utf8'
    );
    const execaSites = [...src.matchAll(/execa\(/g)].map((m) => m.index);
    execaCount += execaSites.length;
    for (const idx of execaSites) {
      const window = src.slice(idx, idx + 600);
      assert.ok(window.includes('timeout:'), `execa call at ${mod} offset ${idx} has no timeout option`);
    }
  }
  assert.ok(execaCount >= 23, `Expected at least 23 execa calls in cluster.js+k8s.js, found ${execaCount}`);
  console.log(`✔ Test 9 passed: All ${execaCount} execa calls in cluster.js+k8s.js carry a timeout (default ${KUBECTL_TIMEOUT_MS}ms).`);

  // Test 10: R44 — the k3d node image is pinned, not floating to the
  // k3d default.
  assert.strictEqual(K3D_NODE_IMAGE, 'rancher/k3s:v1.32.3-k3s1');
  const clusterSrc = await fs.readFile(
    path.join(__dirname, '..', 'packages', 'vigilante_lib', 'src', 'engine', 'cluster.js'), 'utf8'
  );
  assert.ok(clusterSrc.includes(`'--image', K3D_NODE_IMAGE`), 'createK3dCluster must pass --image to k3d cluster create');
  console.log('✔ Test 10 passed: k3d node image pinned to rancher/k3s:v1.32.3-k3s1.');

  // Test 11: M1 — createK3sCluster surfaces readiness failure instead
  // of reporting 'ready'. readyTimeoutMs keeps the API probe fast in
  // tests (default 60000ms in production).
  {
    // Node wait fails + API never ready -> not_ready, with a reason
    // naming both failed checks.
    const notReady = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3s-axonwall-k3s\ndefault',
      FAKE_CURRENT_CONTEXT: 'default',
      FAKE_NODES_JSON: FAKE_K3S_NODES_JSON
      // FAKE_WAIT_OK / FAKE_READY_OK unset: both probes fail.
    } }, () => createK3sCluster('axonwall-k3s', { readyTimeoutMs: 500 }));
    assert.strictEqual(notReady.status, 'not_ready');
    assert.match(notReady.reason, /nodes did not reach Ready state/);
    assert.match(notReady.reason, /API server did not become ready/);

    // Both probes pass -> ready.
    const ready = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3s-axonwall-k3s\ndefault',
      FAKE_CURRENT_CONTEXT: 'default',
      FAKE_NODES_JSON: FAKE_K3S_NODES_JSON,
      FAKE_WAIT_OK: '1',
      FAKE_READY_OK: '1'
    } }, () => createK3sCluster('axonwall-k3s', { readyTimeoutMs: 500 }));
    assert.strictEqual(ready.status, 'ready');
    console.log('✔ Test 11 passed: createK3sCluster returns not_ready (with reason) when readiness fails, ready when it passes.');
  }

  // Test 12: M1 — createK3dCluster surfaces readiness failure instead
  // of reporting 'created'.
  {
    const notReady = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, k3d: FAKE_K3D_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3d-test-cluster\ndefault',
      FAKE_CURRENT_CONTEXT: 'default'
    } }, () => createK3dCluster('test-cluster', { readyTimeoutMs: 500 }));
    assert.strictEqual(notReady.status, 'not_ready');
    assert.match(notReady.reason, /nodes did not reach Ready state/);
    assert.match(notReady.reason, /API server did not become ready/);

    const created = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, k3d: FAKE_K3D_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3d-test-cluster\ndefault',
      FAKE_CURRENT_CONTEXT: 'default',
      FAKE_WAIT_OK: '1',
      FAKE_READY_OK: '1'
    } }, () => createK3dCluster('test-cluster', { readyTimeoutMs: 500 }));
    assert.strictEqual(created.status, 'created');
    console.log('✔ Test 12 passed: createK3dCluster returns not_ready (with reason) when readiness fails, created when it passes.');
  }

  // Test 13: M3 — getClusterInfo never fabricates a running k3s cluster.
  {
    // No k3s anywhere: kubectl answers contexts, none matches the named
    // cluster -> exists:false, zero servers, provider 'unknown' (none
    // was specified and none could be resolved), reason recorded (the
    // old code returned exists:true with serversRunning:1 here).
    const absent = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'minikube',
      FAKE_CURRENT_CONTEXT: 'minikube',
      FAKE_NODES_JSON: '{"items":[]}'
    } }, () => getClusterInfo('vigilante-dev', null));
    assert.strictEqual(absent.exists, false);
    assert.strictEqual(absent.provider, 'unknown');
    assert.match(absent.error, /No kubectl context found/);
    assert.strictEqual(absent.serversRunning, 0);
    assert.strictEqual(absent.serversCount, 0);
    assert.strictEqual(absent.kubectlConnected, false);
    assert.deepStrictEqual(absent.nodes, []);

    // k3s nodes answer, but no context matches the named cluster
    // ('default' is never guessed outside the host k3s kubeconfig):
    // exists:false with the reason, not the fabricated fallback.
    const mismatch = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'default',
      FAKE_CURRENT_CONTEXT: 'default',
      FAKE_NODES_JSON: FAKE_K3S_NODES_JSON
    } }, () => getClusterInfo('other-cluster', 'k3s'));
    assert.strictEqual(mismatch.exists, false);
    assert.strictEqual(mismatch.serversRunning, 0);
    assert.match(mismatch.error, /No kubectl context found/);

    // The matching name reports the real running cluster.
    const present = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
      FAKE_CONTEXTS: 'k3s-axonwall-k3s\ndefault',
      FAKE_CURRENT_CONTEXT: 'default',
      FAKE_NODES_JSON: FAKE_K3S_NODES_JSON
    } }, () => getClusterInfo('axonwall-k3s', 'k3s'));
    assert.strictEqual(present.exists, true);
    assert.strictEqual(present.serversRunning, 1);
    assert.strictEqual(present.serversCount, 1);
    assert.strictEqual(present.kubectlConnected, true);
    assert.strictEqual(present.nodes.length, 1);
    assert.strictEqual(present.nodes[0].status, 'Ready');

    // kubectl itself is broken (M2): a status query reports, it does
    // not throw — exists:false with the reason recorded, never a probe
    // against a guessed context and never a fabricated cluster.
    const broken = await withFakeBinaries({ kubectl: FAKE_KUBECTL_FAILING }, () =>
      getClusterInfo('axonwall-k3s', 'k3s'));
    assert.strictEqual(broken.exists, false);
    assert.strictEqual(broken.serversRunning, 0);
    assert.strictEqual(broken.kubectlConnected, false);
    assert.match(broken.error, /Unable to resolve kubectl context/);
    console.log('✔ Test 13 passed: getClusterInfo reports exists:false with zero servers when no k3s cluster matches, and the real cluster when it does.');
  }

  // Test 14: M3 — listInstances matches a k3s instance to the live
  // cluster by NAME only. The old provider fallback matched every k3s
  // instance to the host's single k3s entry.
  {
    const testDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-k3s-xattrib-'));
    const originalConfigHome = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = testDir;
    try {
      await saveInstanceMetadata('inst-match', { clusterName: 'axonwall-k3s', provider: 'k3s' });
      await saveInstanceMetadata('inst-other', { clusterName: 'other-cluster', provider: 'k3s' });
      const instances = await withFakeBinaries({ kubectl: FAKE_KUBECTL_SCRIPT, env: {
        FAKE_CONTEXTS: 'default',
        FAKE_CURRENT_CONTEXT: 'default',
        FAKE_NODES_JSON: FAKE_K3S_NODES_JSON
      } }, () => listInstances());
      const match = instances.find(i => i.instanceName === 'inst-match');
      const other = instances.find(i => i.instanceName === 'inst-other');
      assert.ok(match && other, 'both instances must be listed');
      assert.strictEqual(match.k3dStatus, 'running');
      assert.strictEqual(match.serversRunning, 1);
      assert.strictEqual(other.k3dStatus, 'not_created');
      assert.strictEqual(other.serversRunning, 0);
      console.log('✔ Test 14 passed: listInstances attributes the live k3s cluster by name only.');
    } finally {
      process.env.XDG_CONFIG_HOME = originalConfigHome;
      await fs.rm(testDir, { recursive: true, force: true });
    }
  }

  console.log('🎉 All K3S / K3D Cluster Provider tests passed successfully!');
}

run().catch((err) => {
  console.error('❌ Test failed:', err);
  process.exit(1);
});
