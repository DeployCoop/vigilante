import assert from 'node:assert';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ScenarioEngine } from '../src/engine/scenarios.js';

// Sweep4 B-7/B-25/B-26/B-58 regressions. NOTE for parent: wire into
// package.json test chain (not owned by Fix Crew B1).
const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-scenarios-'));
try {
  const engine = new ScenarioEngine({ scenarioDir: tmp });

  await fs.writeFile(path.join(tmp, 'bad-step.yaml'),
    'name: Bad Step\nsteps:\n  - name: boom\n    type: kubectl\n    command: "get pods --kubeconfig=/etc/evil"\n');
  await assert.rejects(() => engine.runScenario('bad-step'), /forbidden/, 'global kubectl flags rejected');

  await fs.writeFile(path.join(tmp, 'unknown.yaml'),
    'name: Unknown\nsteps:\n  - name: x\n    type: teleport\n');
  await assert.rejects(() => engine.runScenario('unknown'), /Unknown step type/);

  await fs.writeFile(path.join(tmp, 'empty.yaml'), 'name: Empty\nsteps: []\n');
  await assert.rejects(() => engine.runScenario('empty'), /no steps/);

  await fs.writeFile(path.join(tmp, 'null.yaml'), '\n');
  await assert.rejects(() => engine.runScenario('null'), /malformed/);

  await fs.writeFile(path.join(tmp, 'delay.yaml'),
    'name: Delay\nsteps:\n  - name: wait\n    type: delay\n    seconds: -5\n');
  await assert.rejects(() => engine.runScenario('delay'), /invalid delay/);

  await fs.writeFile(path.join(tmp, 'verb.yaml'),
    'name: Verb\nsteps:\n  - name: x\n    type: kubectl\n    command: "auth can-i delete namespaces"\n');
  await assert.rejects(() => engine.runScenario('verb'), /allowlist/);

  // Namespace insertion before -- (B-25), via a fake kubectl on PATH
  const binDir = path.join(tmp, 'bin');
  await fs.mkdir(binDir);
  const argvFile = path.join(tmp, 'argv.txt');
  await fs.writeFile(path.join(binDir, 'kubectl'),
    `#!/bin/sh\nprintf '%s\\n' "$@" > ${argvFile}\n`, { mode: 0o755 });
  const origPath = process.env.PATH;
  process.env.PATH = `${binDir}:${origPath}`;
  try {
    await fs.writeFile(path.join(tmp, 'ns.yaml'),
      'name: NS\nsteps:\n  - name: exec\n    type: kubectl\n    namespace: staging\n    command: "exec pod -- sh -c \'echo hi\'"\n');
    const result = await engine.runScenario('ns');
    assert.strictEqual(result.completed, true);
    const argv = (await fs.readFile(argvFile, 'utf8')).trim().split('\n');
    assert.deepStrictEqual(argv, ['exec', 'pod', '-n', 'staging', '--', 'sh', '-c', 'echo hi'],
      '-n inserted before --, not into pod argv');
    // Failing kubectl propagates (B-7)
    await fs.writeFile(path.join(binDir, 'kubectl'), '#!/bin/sh\nexit 3\n', { mode: 0o755 });
    await assert.rejects(() => engine.runScenario('ns'), /Command failed|exit/i);
  } finally {
    process.env.PATH = origPath;
  }

  // listScenarios: one bad YAML does not drop the rest (B-26)
  await fs.writeFile(path.join(tmp, 'broken.yaml'), 'name: [unclosed\n');
  const listed = await engine.listScenarios();
  assert.ok(listed.some((s) => s.id === 'ns'), 'valid scenarios still listed despite broken sibling');
  console.log('✔ test-scenarios: B-7/B-25/B-26/B-58 regressions passed.');
} finally {
  await fs.rm(tmp, { recursive: true, force: true });
}
