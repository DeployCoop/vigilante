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
  const cleanVerdict = await executeWasmDetector(plugin, { destPort: 80, rate: 10 });
  if (cleanVerdict.verdict !== 'CLEAN' || cleanVerdict.rawScore !== 90) {
    throw new Error(`Unexpected clean verdict: ${JSON.stringify(cleanVerdict)}`);
  }
  console.log(`✔ Test 2 passed: Normal event evaluated by Wasm: [${cleanVerdict.verdict}] (Score: ${cleanVerdict.rawScore}).`);

  // Test 3: Execute Wasm detector on anomalous traffic
  const threatVerdict = await executeWasmDetector(plugin, { destPort: 445, rate: 800 });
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
  if (typeof memProbe.exports.mem_pages !== 'function' || await memProbe.exports.mem_pages() !== 1) {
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

  // Test 8 (B-5/B-46/B-47/B-69/B-70): bounds, honesty, fail-closed
  const { decompileWasmToWat } = await import('../src/engine/wasm.js');
  let nullErr = null;
  try { await loadWasmPlugin(null); } catch (e) { nullErr = e; }
  if (!nullErr) throw new Error('loadWasmPlugin(null) must not substitute the default detector');
  let importErr = null;
  try { await loadWasmPlugin(DEFAULT_DETECTOR_WASM_BYTES, { evil: { run: () => 1 } }); } catch (e) { importErr = e; }
  if (!importErr) throw new Error('caller host imports must be refused by default');
  const unknownVerdict = await executeWasmDetector(plugin, { destPort: 'x', rate: NaN });
  if (unknownVerdict.verdict !== 'UNKNOWN') throw new Error(`invalid event must be UNKNOWN, got ${unknownVerdict.verdict}`);
  // Infinite-loop detector: (func (export "detect_threat") (param i32 i32) (result i32) (loop (br 0)) (i32.const 0))
  const loopBytes = new Uint8Array([
    0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
    0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,
    0x07,0x11,0x01,0x0d,0x64,0x65,0x74,0x65,0x63,0x74,0x5f,0x74,0x68,0x72,0x65,0x61,0x74,0x00,0x00,
    0x0a,0x0b,0x01,0x09,0x00,0x03,0x40,0x0c,0x00,0x0b,0x41,0x00,0x0b
  ]);
  const loopPlugin = await loadWasmPlugin(loopBytes);
  const t0 = Date.now();
  let timeoutErr = null;
  try { await executeWasmDetector(loopPlugin, { destPort: 80, rate: 1 }, { timeoutMs: 500 }); } catch (e) { timeoutErr = e; }
  if (!timeoutErr || !/timed out/.test(timeoutErr.message)) throw new Error(`looping detector must time out, got ${timeoutErr}`);
  if (Date.now() - t0 > 10000) throw new Error('looping detector was not terminated promptly');
  const decompiled = await decompileWasmToWat(DEFAULT_DETECTOR_WASM_BYTES);
  if (decompiled.synthetic !== true || !decompiled.exports.includes('detect_threat')) {
    throw new Error('decompile must be a labelled skeleton with real exports');
  }
  if (decompiled.wat.includes('i32.add')) throw new Error('decompile must not fabricate function bodies');
  // Crafted section length (LEB with high bits) must not loop forever
  const crafted = Buffer.from([0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00, 0x01, 0xff,0xff,0xff,0xff,0x7f, 0x00]);
  const craftedRes = await decompileWasmToWat(crafted);
  if (!craftedRes.truncated) throw new Error('crafted section length must be reported truncated');
  let overwriteErr = null;
  try { await installWasmPlugin('custom-smb-detector', DEFAULT_DETECTOR_WASM_BYTES); } catch (e) { overwriteErr = e; }
  if (!overwriteErr) throw new Error('install must not silently overwrite an existing plugin');
  let magicErr = null;
  try { await installWasmPlugin('not-wasm', Buffer.from('hello world!')); } catch (e) { magicErr = e; }
  if (!magicErr) throw new Error('install must validate wasm magic');
  console.log('✔ Test 8 passed: B-5 worker timeout, B-46/B-47/B-69/B-70 fail-closed honesty.');

  console.log('🎉 ALL 8 WASM PLUGIN TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Wasm test failure:', err);
  process.exit(1);
});
