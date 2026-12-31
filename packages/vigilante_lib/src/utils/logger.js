import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

function resolveLogPath() {
  if (process.env.VIGILANTE_LOG_FILE) return process.env.VIGILANTE_LOG_FILE;
  const s = process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state');
  const dir = path.join(s, 'vigilante');
  try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch {}
  return path.join(dir, 'vigilante.log');
}
const LOG_FILE_PATH = resolveLogPath(); // L3: was predictable shared /tmp

/**
 * Append a formatted log entry to /tmp/.vigilante.log
 * @param {string} level - 'DEBUG' | 'INFO' | 'WARN' | 'ERROR'
 * @param {string} tag - Component or action tag, e.g. 'UI:KEY' or 'CLUSTER'
 * @param {string} message - Primary log text
 * @param {any} [details] - Optional extra metadata or error object
 */
export function writeDebugLog(level, tag, message, details = null) {
  try {
    const timestamp = new Date().toISOString();
    let entry = `[${timestamp}] [${level.padEnd(5)}] [${tag}] ${message}`;

    if (details !== null && details !== undefined) {
      if (details instanceof Error) {
        entry += `\n  Stack: ${details.stack || details.message}`;
      } else if (typeof details === 'object') {
        try {
          entry += `\n  Data: ${JSON.stringify(details)}`;
        } catch {
          entry += `\n  Data: [Circular or unstringifiable object]`;
        }
      } else {
        entry += `\n  Details: ${details}`;
      }
    }

    entry += '\n';

    // Synchronous append so logs are never lost on immediate exit or crash.
    // The log carries command lines and error text (R05): it is created
    // 0600, and a pre-existing world-readable copy is tightened on write
    // so credentials can no longer sit in a world-readable file.
    try { if (fs.lstatSync(LOG_FILE_PATH).isSymbolicLink()) return; } catch {}
    fs.appendFileSync(LOG_FILE_PATH, entry, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(LOG_FILE_PATH, 0o600);
    } catch {
      // Best effort only (e.g. a root-owned log): the content redaction in
      // utils/exec.js is the primary control; the mode is defense in depth.
    }
  } catch {
    // Fail-safe: silently continue if logging fails
  }
}

export const logger = {
  debug: (tag, message, details) => writeDebugLog('DEBUG', tag, message, details),
  info: (tag, message, details) => writeDebugLog('INFO', tag, message, details),
  warn: (tag, message, details) => writeDebugLog('WARN', tag, message, details),
  error: (tag, message, details) => writeDebugLog('ERROR', tag, message, details),
  getLogPath: () => LOG_FILE_PATH
};
