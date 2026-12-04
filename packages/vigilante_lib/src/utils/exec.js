import { execa } from 'execa';
import fs from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import path from 'node:path';
import { logger } from './logger.js';

// A --set key (or a long flag) is treated as a secret when its name looks
// like a credential — except names ending in "Name", which hold a resource
// name (e.g. ingress.tls[0].secretName=opencti-tls), not a secret value.
// Redaction applies to the LOGGED command string and to error messages
// only; the real argv passed to execa is untouched.
const SECRET_KEY_PATTERN = /(password|passwd|token|secret|api[-_]?key)/i;

function redactKeyValuePair(pair) {
  const eq = pair.indexOf('=');
  if (eq === -1) return pair;
  const key = pair.slice(0, eq);
  if (!SECRET_KEY_PATTERN.test(key) || /name$/i.test(key)) return pair;
  return `${key}=<redacted>`;
}

function redactArgsForLog(args) {
  const out = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i]);
    if ((arg === '--set' || arg === '--set-string') && i + 1 < args.length) {
      out.push(arg);
      out.push(String(args[i + 1]).split(',').map(redactKeyValuePair).join(','));
      i += 1;
      continue;
    }
    const setEq = arg.match(/^(--set(?:-string)?=)(.*)$/);
    if (setEq) {
      out.push(setEq[1] + setEq[2].split(',').map(redactKeyValuePair).join(','));
      continue;
    }
    const flagEq = arg.match(/^(--[^=]*?(?:password|passwd|token|secret|api[-_]?key)[^=]*)=(.+)$/i);
    if (flagEq && !/name$/i.test(flagEq[1])) {
      out.push(`${flagEq[1]}=<redacted>`);
      continue;
    }
    if (/^--[^=]*?(?:password|passwd|token|secret|api[-_]?key)$/i.test(arg) && !/name$/i.test(arg) && i + 1 < args.length) {
      out.push(arg, '<redacted>');
      i += 1;
      continue;
    }
    out.push(arg);
  }
  return out;
}

/**
 * Render a command for logs/errors with secret values redacted (R05).
 * The real argv is never altered — this is display-only, so a helm
 * --set secrets.adminPassword=... (or any --password/--token flag) can
 * no longer leak into /tmp/.vigilante.log or an error message.
 */
export function redactCommandArgs(file, args = []) {
  return [file, ...redactArgsForLog(args)].join(' ');
}

/**
 * Execute a command with options and formatted errors
 */
export async function exec(file, args = [], options = {}) {
  const commandStr = redactCommandArgs(file, args);
  logger.debug('EXEC', `Running: ${commandStr}`);
  try {
    const result = await execa(file, args, {
      ...options,
      all: true
    });
    logger.debug('EXEC:DONE', `Command succeeded: ${commandStr}`);
    return result;
  } catch (error) {
    const enhancedError = new Error(`Command failed: ${commandStr}\n${error.stderr || error.stdout || error.message}`);
    enhancedError.exitCode = error.exitCode;
    enhancedError.originalError = error;
    logger.error('EXEC:FAIL', `Command failed: ${commandStr}`, enhancedError);
    throw enhancedError;
  }
}

/**
 * Execute a command with line-by-line output streaming
 */
export async function execStream(file, args = [], { onLog, ...options } = {}) {
  const commandStr = redactCommandArgs(file, args);
  logger.debug('EXEC:STREAM', `Starting stream: ${commandStr}`);
  try {
    const subprocess = execa(file, args, {
      ...options,
      all: true
    });

    if (onLog && subprocess.all) {
      subprocess.all.on('data', (chunk) => {
        const text = chunk.toString().trim();
        if (text) {
          const lines = text.split('\n');
          for (const line of lines) {
            const cleanLine = line.trim();
            if (cleanLine) {
              logger.debug('EXEC:OUTPUT', cleanLine);
              onLog(cleanLine);
            }
          }
        }
      });
    }

    const res = await subprocess;
    logger.debug('EXEC:STREAM:DONE', `Stream completed: ${commandStr}`);
    return res;
  } catch (error) {
    const detail = error.stderr || error.stdout || error.all || error.shortMessage || error.message;
    const enhancedError = new Error(`Command failed: ${commandStr}\n${detail}`);
    enhancedError.exitCode = error.exitCode;
    enhancedError.originalError = error;
    logger.error('EXEC:STREAM:FAIL', `Stream failed: ${commandStr}`, enhancedError);
    throw enhancedError;
  }
}

/**
 * Check if a command is available in PATH.
 * Falls back to scanning PATH directly: minimal environments may not
 * ship a `which` binary, and depending on it made every prerequisite
 * report "missing" there.
 */
export async function commandExists(command) {
  try {
    await execa('which', [command]);
    return true;
  } catch {
    // fall through to the PATH scan
  }
  const extensions = process.platform === 'win32'
    ? (process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').map(e => e.toLowerCase())
    : [''];
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of extensions) {
      try {
        await fs.access(path.join(dir, command + ext), fsConstants.X_OK);
        return true;
      } catch {
        // not in this dir
      }
    }
  }
  return false;
}

/**
 * Execute a shell command string with piping support
 */
export async function execShell(commandString, options = {}) {
  return execa(commandString, { shell: true, ...options });
}
