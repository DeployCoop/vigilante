/**
 * WebAssembly (Wasm) Extensible Detection & Containment Engine
 * Executes user-authored detection rules in a worker thread with a hard
 * terminate deadline (instantiate + each call), memory capped. Caller
 * host imports are refused unless explicitly opted in (then in-process,
 * no CPU bound — caller discipline).
 */

import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { getVigilanteWasmDir, sanitizePathComponent, resolvePathInside } from './config.js';
import { logger } from '../utils/logger.js';

/**
 * Minimal valid WebAssembly binary exporting `detect_threat(port: i32, rate: i32) -> i32`
 */
export const DEFAULT_DETECTOR_WASM_BYTES = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x11, 0x01, 0x0d, 0x64, 0x65, 0x74, 0x65, 0x63, 0x74, 0x5f, 0x74, 0x68, 0x72, 0x65, 0x61, 0x74, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
]);

export const MAX_WASM_PLUGIN_BYTES = 16 * 1024 * 1024;
export const WASM_INSTANTIATE_TIMEOUT_MS = 30000;
export const WASM_EXECUTE_TIMEOUT_MS = 5000;

const WASM_WORKER_CODE = `
const { parentPort, workerData } = require('node:worker_threads');
(async () => {
  try {
    const bytes = new Uint8Array(workerData.bytes);
    const imports = { env: { memory: new WebAssembly.Memory({ initial: 1, maximum: 10 }), abort: () => {} } };
    const { instance } = await WebAssembly.instantiate(bytes, imports);
    if (workerData.mode === 'load') {
      parentPort.postMessage({ ok: true, exports: Object.entries(instance.exports).map(([name, v]) => ({ name, kind: typeof v })) });
      return;
    }
    const fn = instance.exports[workerData.fnName];
    if (typeof fn !== 'function') {
      parentPort.postMessage({ ok: false, error: 'export ' + workerData.fnName + ' is not a function' });
      return;
    }
    const result = fn(...workerData.args);
    parentPort.postMessage({ ok: true, result: typeof result === 'bigint' ? { __bigint: result.toString() } : result });
  } catch (err) {
    parentPort.postMessage({ ok: false, error: String(err && err.message || err) });
  }
})();
`;

function runWasmInWorker(bytes, { mode, fnName = null, args = [], timeoutMs }) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(WASM_WORKER_CODE, {
      eval: true,
      workerData: { bytes: Array.from(bytes), mode, fnName, args }
    });
    const timer = setTimeout(() => {
      worker.terminate().finally(() =>
        reject(new Error(`Wasm ${mode} timed out after ${timeoutMs}ms (worker terminated)`)));
    }, timeoutMs);
    worker.once('message', (msg) => {
      clearTimeout(timer);
      worker.terminate().finally(() => {
        if (msg.ok) resolve(msg);
        else reject(new Error(msg.error || 'Wasm worker failed'));
      });
    });
    worker.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function readWasmSource(wasmSource) {
  if (typeof wasmSource === 'string') {
    const stat = await fs.stat(wasmSource);
    if (stat.size > MAX_WASM_PLUGIN_BYTES) {
      throw new Error(`Wasm plugin exceeds the ${MAX_WASM_PLUGIN_BYTES}-byte size cap (${stat.size} bytes); refusing to read.`);
    }
    return fs.readFile(wasmSource);
  }
  if (Buffer.isBuffer(wasmSource) || wasmSource instanceof Uint8Array) {
    if (wasmSource.length > MAX_WASM_PLUGIN_BYTES) {
      throw new Error(`Wasm plugin exceeds the ${MAX_WASM_PLUGIN_BYTES}-byte size cap (${wasmSource.length} bytes); refusing to instantiate.`);
    }
    return Buffer.from(wasmSource);
  }
  throw new Error('Invalid Wasm source: expected Buffer, Uint8Array, or file path (no default detector substitution)');
}

function assertWasmMagic(bytes) {
  if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new Error('Invalid WASM magic header (expected \\0asm)');
  }
}

/**
 * Load a WebAssembly detector module. Instantiation runs in a worker
 * with a hard deadline. Returns { bytes, exportNames, exports } where
 * exports.<name>(...args) is an async worker-backed call.
 * Caller host imports are refused unless options.allowHostImports.
 */
export async function loadWasmPlugin(wasmSource, imports = {}, options = {}) {
  const bytes = await readWasmSource(wasmSource);
  assertWasmMagic(bytes);
  const importKeys = imports && typeof imports === 'object' ? Object.keys(imports) : [];
  const envKeys = imports?.env && typeof imports.env === 'object' ? Object.keys(imports.env) : [];
  const extraImports = [
    ...importKeys.filter((k) => k !== 'env'),
    ...envKeys.filter((k) => k !== 'memory' && k !== 'abort').map((k) => `env.${k}`)
  ];
  if (extraImports.length > 0 && options.allowHostImports !== true) {
    throw new Error(`Caller host imports refused (${extraImports.join(', ')}): pass options.allowHostImports=true to opt into in-process execution without a CPU bound`);
  }
  const timeoutMs = Math.min(60000, Math.max(100, Number(options.timeoutMs) || WASM_INSTANTIATE_TIMEOUT_MS));

  if (options.allowHostImports === true && extraImports.length > 0) {
    const { env: callerEnv = {}, ...otherImports } = imports || {};
    const hostImports = {
      ...otherImports,
      env: {
        ...callerEnv,
        memory: new WebAssembly.Memory({ initial: 1, maximum: 10 }),
        abort: () => logger.error('WASM', 'Wasm plugin triggered abort()')
      }
    };
    Object.freeze(hostImports.env);
    Object.freeze(hostImports);
    const { instance, module } = await WebAssembly.instantiate(bytes, hostImports);
    logger.warn('WASM', 'Loaded Wasm plugin IN-PROCESS with caller host imports (no CPU bound)');
    return { bytes, instance, module, exportNames: Object.keys(instance.exports), exports: instance.exports, inProcess: true };
  }

  const { exports: exportList } = await runWasmInWorker(bytes, { mode: 'load', timeoutMs });
  const exportNames = exportList.map((e) => e.name);
  const exportsProxy = new Proxy({}, {
    get: (_t, prop) => {
      if (typeof prop !== 'string') return undefined;
      if (!exportNames.includes(prop)) return undefined;
      return async (...args) => {
        const msg = await runWasmInWorker(bytes, {
          mode: 'call', fnName: prop, args,
          timeoutMs: Math.min(60000, Math.max(100, Number(options.executeTimeoutMs) || WASM_EXECUTE_TIMEOUT_MS))
        });
        return msg.result && typeof msg.result === 'object' && '__bigint' in msg.result
          ? BigInt(msg.result.__bigint) : msg.result;
      };
    },
    has: (_t, prop) => exportNames.includes(prop),
    ownKeys: () => [...exportNames],
    getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true })
  });
  logger.info('WASM', `Loaded WebAssembly plugin (Exports: ${exportNames.join(', ')})`);
  return { bytes, exportNames, exports: exportsProxy, inProcess: false };
}

/**
 * Execute detection function inside Wasm plugin (worker, hard deadline).
 * Invalid inputs / non-finite scores yield UNKNOWN, never CLEAN (B-70).
 */
export async function executeWasmDetector(plugin, event = {}, options = {}) {
  const port = Number(event.destPort ?? event.port ?? 80);
  const rate = Number(event.rate ?? event.count ?? 1);
  if (!Number.isInteger(port) || port < 0 || port > 65535 || !Number.isFinite(rate) || rate < 0) {
    return {
      rawScore: null, verdict: 'UNKNOWN', severity: 'UNKNOWN',
      error: `Invalid detector event: port=${event.destPort ?? event.port} rate=${event.rate ?? event.count}`,
      port: Number.isFinite(port) ? port : null,
      rate: Number.isFinite(rate) ? rate : null,
      timestamp: new Date().toISOString()
    };
  }
  const fnName = ['detect_threat', 'analyze', 'evaluate']
    .find((n) => plugin?.exportNames?.includes(n) || typeof plugin?.exports?.[n] === 'function');
  if (!fnName) {
    throw new Error('Wasm plugin does not export a valid detector function (detect_threat/analyze/evaluate)');
  }
  let raw;
  if (plugin.inProcess) {
    raw = plugin.exports[fnName](port, rate);
  } else if (plugin.bytes) {
    const timeoutMs = Math.min(60000, Math.max(100, Number(options.timeoutMs) || WASM_EXECUTE_TIMEOUT_MS));
    const msg = await runWasmInWorker(plugin.bytes, { mode: 'call', fnName, args: [port, rate], timeoutMs });
    raw = msg.result && typeof msg.result === 'object' && '__bigint' in msg.result
      ? BigInt(msg.result.__bigint) : msg.result;
  } else {
    raw = await plugin.exports[fnName](port, rate);
  }
  const rawScore = typeof raw === 'bigint' ? Number(raw) : Number(raw);
  if (!Number.isFinite(rawScore)) {
    return {
      rawScore: null, verdict: 'UNKNOWN', severity: 'UNKNOWN',
      error: `Detector returned a non-finite score: ${String(raw)}`,
      port, rate, timestamp: new Date().toISOString()
    };
  }
  let verdict = 'CLEAN';
  let severity = 'LOW';
  if (rawScore > 1000) {
    verdict = 'CRITICAL_ANOMALY';
    severity = 'CRITICAL';
  } else if (rawScore > 400) {
    verdict = 'SUSPICIOUS_ACTIVITY';
    severity = 'HIGH';
  }
  return { rawScore, verdict, severity, port, rate, timestamp: new Date().toISOString() };
}

/** List installed WebAssembly plugins. */
export async function listWasmPlugins() {
  const wasmDir = getVigilanteWasmDir();
  let files;
  try {
    files = await fs.readdir(wasmDir);
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
  const plugins = [];
  for (const file of files) {
    if (!file.endsWith('.wasm')) continue;
    const fullPath = path.join(wasmDir, file);
    const stat = await fs.lstat(fullPath);
    if (stat.isSymbolicLink() || !stat.isFile()) continue;
    plugins.push({
      name: file.slice(0, -'.wasm'.length),
      fileName: file,
      filePath: fullPath,
      sizeBytes: stat.size,
      installedAt: stat.mtime.toISOString()
    });
  }
  return plugins;
}

/** Install a WebAssembly plugin (magic-validated, 0600, no silent overwrite). */
export async function installWasmPlugin(pluginName, wasmBytes = DEFAULT_DETECTOR_WASM_BYTES, options = {}) {
  const bytes = Buffer.isBuffer(wasmBytes) || wasmBytes instanceof Uint8Array
    ? Buffer.from(wasmBytes) : null;
  if (!bytes) throw new Error('installWasmPlugin requires Buffer/Uint8Array wasmBytes');
  if (bytes.length > MAX_WASM_PLUGIN_BYTES) {
    throw new Error(`Wasm plugin exceeds the ${MAX_WASM_PLUGIN_BYTES}-byte size cap (${bytes.length} bytes); refusing to install.`);
  }
  assertWasmMagic(bytes);
  const wasmDir = getVigilanteWasmDir();
  await fs.mkdir(wasmDir, { recursive: true, mode: 0o700 });
  const safeName = sanitizePathComponent(pluginName);
  const fileName = safeName.endsWith('.wasm') ? safeName : `${safeName}.wasm`;
  const targetPath = resolvePathInside(wasmDir, fileName);
  await fs.writeFile(targetPath, bytes, { mode: 0o600, flag: options.overwrite === true ? 'w' : 'wx' });
  logger.info('WASM', `Installed WebAssembly plugin: ${targetPath}`);
  return targetPath;
}

// ==============================================================================
// CTF Reverse Engineering: WASM Disassembler & Binary Triage
// ==============================================================================

/**
 * Structural Wasm triage: parses section/import/export headers with
 * bounds-checked unsigned LEB128. This is NOT a disassembler — the WAT
 * output is a labelled skeleton (synthetic:true), never fabricated
 * function bodies (B-47).
 */
export async function decompileWasmToWat(wasmSource) {
  const bytes = await readWasmSource(wasmSource);
  assertWasmMagic(bytes);
  const version = bytes.readUInt32LE(4);
  const sections = [];
  const exportedEntries = [];
  const importedEntries = [];
  const dataStrings = [];
  const SECTION_NAMES = {
    0: 'custom', 1: 'type', 2: 'import', 3: 'function', 4: 'table',
    5: 'memory', 6: 'global', 7: 'export', 8: 'start', 9: 'element',
    10: 'code', 11: 'data', 12: 'datacount'
  };
  const KIND_NAMES = ['func', 'table', 'memory', 'global'];

  // Unsigned LEB128 with BigInt math; returns [value(BigInt), nextOffset].
  function readUleb(buf, offset) {
    let result = 0n;
    let shift = 0n;
    let pos = offset;
    while (pos < buf.length && shift < 64n) {
      const byte = buf[pos++];
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) return [result, pos];
      shift += 7n;
    }
    throw new Error('Malformed WASM: unterminated or oversized LEB128');
  }
  function readName(buf, offset) {
    const [len, pos] = readUleb(buf, offset);
    if (len > BigInt(buf.length - pos)) throw new Error('Malformed WASM: name length exceeds section');
    return [buf.subarray(pos, pos + Number(len)).toString('utf8'), pos + Number(len)];
  }
  const escapeWatString = (str) => String(str).replace(/["\\\u0000-\u001f\u007f]/g,
    (c) => (c === '"' ? '\\"' : c === '\\' ? '\\\\' : '\\' + c.charCodeAt(0).toString(16).padStart(2, '0')));

  let offset = 8;
  let truncated = false;
  while (offset < bytes.length) {
    const sectionId = bytes[offset++];
    const [sectionLenBig, payloadStart] = readUleb(bytes, offset);
    if (sectionLenBig > BigInt(bytes.length - payloadStart)) {
      truncated = true;
      sections.push({ id: sectionId, name: SECTION_NAMES[sectionId] || `unknown_${sectionId}`, offset: payloadStart, length: Number(sectionLenBig), truncated: true });
      break;
    }
    const sectionLen = Number(sectionLenBig);
    const sectionEnd = payloadStart + sectionLen;
    const payload = bytes.subarray(payloadStart, sectionEnd);
    sections.push({ id: sectionId, name: SECTION_NAMES[sectionId] || `unknown_${sectionId}`, offset: payloadStart, length: sectionLen });

    try {
      if (sectionId === 2) { // import
        let [count, pos] = readUleb(payload, 0);
        count = Math.min(Number(count), 10000);
        for (let i = 0; i < count && pos < payload.length; i++) {
          let mod, name, kind;
          [mod, pos] = readName(payload, pos);
          [name, pos] = readName(payload, pos);
          kind = payload[pos++];
          importedEntries.push({ module: mod, name, kind: KIND_NAMES[kind] || `unknown_${kind}` });
          // Skip kind-specific descriptor conservatively: stop parsing
          // further imports rather than guessing descriptor lengths.
          break;
        }
        if (count > importedEntries.length) {
          importedEntries.push({ note: `${count - importedEntries.length} further import(s) not parsed (descriptor skipping unsupported)` });
        }
      } else if (sectionId === 7) { // export
        let [count, pos] = readUleb(payload, 0);
        count = Math.min(Number(count), 10000);
        for (let i = 0; i < count && pos < payload.length; i++) {
          let name;
          [name, pos] = readName(payload, pos);
          const kind = payload[pos++];
          const [, next] = readUleb(payload, pos);
          pos = next;
          exportedEntries.push({ name, kind: KIND_NAMES[kind] || `unknown_${kind}` });
        }
      } else if (sectionId === 11) { // data strings
        const asciiMatch = payload.toString('latin1').match(/[\x20-\x7E]{4,}/g);
        if (asciiMatch) dataStrings.push(...asciiMatch.slice(0, 200));
      }
    } catch (err) {
      sections[sections.length - 1].parseError = err.message;
    }
    offset = sectionEnd; // monotonic: sectionLen >= 0 and bounded above
  }

  const watLines = [];
  watLines.push('(module');
  watLines.push(`  ;; Vigilante structural skeleton (synthetic — NOT a disassembly; function bodies not decoded)`);
  watLines.push(`  ;; WebAssembly v${version}; sections: ${sections.map((x) => x.name).join(', ')}${truncated ? ' (TRUNCATED)' : ''}`);
  for (const imp of importedEntries) {
    if (imp.module) watLines.push(`  ;; import ${escapeWatString(imp.module)}.${escapeWatString(imp.name)} (${imp.kind})`);
    else if (imp.note) watLines.push(`  ;; ${imp.note}`);
  }
  for (const exp of exportedEntries) {
    watLines.push(`  (export "${escapeWatString(exp.name)}" (${exp.kind} ;; index not decoded))`);
  }
  if (dataStrings.length > 0) {
    watLines.push('  ;; Static strings found in data section (offsets not decoded):');
    for (const str of dataStrings.slice(0, 50)) {
      watLines.push(`  ;;   "${escapeWatString(str)}"`);
    }
  }
  watLines.push(')');

  return {
    wat: watLines.join('\n'),
    synthetic: true,
    runner: 'none',
    truncated,
    version,
    exports: exportedEntries.map((e) => e.name),
    exportEntries: exportedEntries,
    imports: importedEntries,
    sections,
    dataStrings
  };
}

/**
 * Generates an automated static triage report for a binary
 */
export async function generateBinaryTriageReport({
  binaryBuffer,
  fileName = 'target_binary'
} = {}) {
  if (!binaryBuffer || !Buffer.isBuffer(binaryBuffer)) {
    throw new Error('Valid Buffer required for binary triage report');
  }

  if (binaryBuffer.length > 64 * 1024 * 1024) {
    throw new Error('Binary exceeds 64MB triage cap');
  }
  fileName = String(fileName).replace(/[\u0000-\u001f\u007f`]/g, ' ').slice(0, 128);
  const { checksec } = await import('./ctf-tools.js');
  const sec = checksec(binaryBuffer);

  // Extract strings
  const rawString = binaryBuffer.toString('latin1');
  const matches = rawString.match(/[\x20-\x7E]{4,}/g) || [];

  const candidateFlags = matches.filter(s =>
    /VIGILANTE\{|FLAG\{|CTF\{/i.test(s)
  );

  const interestingStrings = matches.filter(s =>
    /(https?:\/\/|\/bin\/|\/etc\/|system|execve|strcpy|gets|ptrace|password|admin)/i.test(s)
  );

  const md = [];
  md.push(`# 🛡️ Vigilante Static Binary Triage: ${fileName}`);
  md.push(`Generated: ${new Date().toISOString()} | Size: ${binaryBuffer.length} bytes\n`);

  md.push(`## 1. Security Mitigations (checksec)`);
  md.push(`| Mitigation | Status | Implication |`);
  md.push(`| :--- | :--- | :--- |`);
  md.push(`| **Architecture** | \`${sec.arch}\` | Instruction set |`);
  md.push(`| **RELRO** | \`${sec.relro}\` | GOT overwrite possible if Partial/No |`);
  md.push(`| **Stack Canary** | \`${sec.canary ? '✔ Enabled' : '✖ Disabled'}\` | ${sec.canary ? 'Canary bypass or leak needed' : 'Direct stack return address overwrite possible'} |`);
  md.push(`| **NX (No-Execute)** | \`${sec.nx ? '✔ Enabled' : '✖ Disabled'}\` | ${sec.nx ? 'Stack is non-executable; ROP/ret2libc required' : 'Shellcode on stack is executable'} |`);
  md.push(`| **PIE (ASLR)** | \`${sec.pie ? '✔ Enabled' : '✖ Disabled'}\` | ${sec.pie ? 'Base address randomized; memory leak required' : 'Static binary offsets are fixed'} |\n`);

  md.push(`## 2. Flag Candidates Detected (${candidateFlags.length})`);
  if (candidateFlags.length > 0) {
    for (const f of candidateFlags) {
      md.push(`- \`${f}\``);
    }
  } else {
    md.push(`_No raw unencrypted flag strings detected._`);
  }
  md.push('');

  md.push(`## 3. Notable Suspicious Strings & Calls (${interestingStrings.length})`);
  for (const s of interestingStrings.slice(0, 15)) {
    md.push(`- \`${s}\``);
  }

  return {
    fileName,
    mitigations: sec,
    candidateFlags,
    interestingStrings,
    reportMarkdown: md.join('\n')
  };
}
