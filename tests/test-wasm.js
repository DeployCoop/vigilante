import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  DEFAULT_DETECTOR_WASM_BYTES,
  loadWasmPlugin,
  executeWasmDetector,
  listWasmPlugins,
  installWasmPlugin,
  MAX_WASM_PLUGIN_BYTES
} from '../src/engine/wasm.js';
import { getVigilanteWasmDir } from '../src/engine/config.js';

async function runTests() {
  console.log('🧪 Testing WebAssembly (Wasm) Extensible Detection & Containment Engine...');

  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-wasm-'));
  process.env.XDG_CONFIG_HOME = tempDir;

  // Test 1: Load in-memory Wasm plugin
  const plugin = await loadWasmPlugin(DEFAULT_DETECTOR_WASM_BYTES);
  if (typeof plugin.exports.detect_threat !== 'function') {
    throw new Error('detect_threat was not exported by Wasm instance');
  }
  console.log('✔ Test 1 passed: Sandboxed WebAssembly plugin loaded and validated.');

  // Test 2: Execute Wasm detector on normal traffic
  const cleanVerdict = executeWasmDetector(plugin, { destPort: 80, rate: 10 });
  if (cleanVerdict.verdict !== 'CLEAN' || cleanVerdict.rawScore !== 90) {
    throw new Error(`Unexpected clean verdict: ${JSON.stringify(cleanVerdict)}`);
  }
  console.log(`✔ Test 2 passed: Normal event evaluated by Wasm: [${cleanVerdict.verdict}] (Score: ${cleanVerdict.rawScore}).`);

  // Test 3: Execute Wasm detector on anomalous traffic
  const threatVerdict = executeWasmDetector(plugin, { destPort: 445, rate: 800 });
  if (threatVerdict.verdict !== 'CRITICAL_ANOMALY' || threatVerdict.rawScore !== 1245) {
    throw new Error(`Unexpected threat verdict: ${JSON.stringify(threatVerdict)}`);
  }
  console.log(`✔ Test 3 passed: Anomalous event evaluated by Wasm: [${threatVerdict.verdict}] (Score: ${threatVerdict.rawScore}).`);

  // Test 4: Install and list persistent Wasm plugins
  const installedPath = await installWasmPlugin('custom-smb-detector', DEFAULT_DETECTOR_WASM_BYTES);
  const plugins = await listWasmPlugins();
  if (plugins.length !== 1 || plugins[0].name !== 'custom-smb-detector') {
    throw new Error(`Expected 1 installed plugin, got: ${plugins.length}`);
  }
  console.log(`✔ Test 4 passed: Plugin installed to disk and discovered in registry (${installedPath}).`);

  // Test 5: R38 — a traversal plugin name cannot escape the wasm dir.
  const wasmDir = getVigilanteWasmDir();
  const evilPath = await installWasmPlugin('../../evil', DEFAULT_DETECTOR_WASM_BYTES);
  if (!evilPath.startsWith(wasmDir + path.sep)) {
    throw new Error(`Traversal install escaped the wasm dir: ${evilPath}`);
  }
  const escaped = await fs.access(path.join(tempDir, 'evil')).then(() => true).catch(() => false);
  if (escaped) {
    throw new Error('Traversal install created a file outside the wasm dir');
  }
  console.log(`✔ Test 5 passed: Traversal plugin name contained inside the wasm dir (${evilPath}).`);

  // Test 6: R38 — caller imports cannot override the host env.memory.
  // Minimal module importing env.memory and exporting mem_pages()
  // (memory.size). Host memory is 1 page; the caller passes 99.
  const memProbeBytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x02, 0x0f, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x01,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x0d, 0x01, 0x09, 0x6d, 0x65, 0x6d, 0x5f, 0x70, 0x61, 0x67, 0x65, 0x73, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x3f, 0x00, 0x0b
  ]);
  const memProbe = await loadWasmPlugin(memProbeBytes, {
    env: { memory: new WebAssembly.Memory({ initial: 99, maximum: 99 }) }
  });
  if (typeof memProbe.exports.mem_pages !== 'function' || memProbe.exports.mem_pages() !== 1) {
    throw new Error('Caller-supplied env.memory overrode the host memory');
  }
  console.log('✔ Test 6 passed: Caller env.memory cannot override the host memory (mem_pages() == 1).');

  // Test 7: R38 — oversized plugins are refused at load and install.
  const tooBig = new Uint8Array(MAX_WASM_PLUGIN_BYTES + 1);
  let loadErr = null;
  try {
    await loadWasmPlugin(tooBig);
  } catch (err) {
    loadErr = err;
  }
  if (!loadErr || !loadErr.message.includes('size cap')) {
    throw new Error(`Oversized load should throw a size-cap error, got: ${loadErr}`);
  }
  let installErr = null;
  try {
    await installWasmPlugin('too-big', tooBig);
  } catch (err) {
    installErr = err;
  }
  if (!installErr || !installErr.message.includes('size cap')) {
    throw new Error(`Oversized install should throw a size-cap error, got: ${installErr}`);
  }
  console.log('✔ Test 7 passed: Oversized plugins refused at load and install.');

  console.log('🎉 ALL 7 WASM PLUGIN TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Wasm test failure:', err);
  process.exit(1);
});
