import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { logger } from '../utils/logger.js';
import { resolvePathInside, sanitizePathComponent } from './config.js';

/**
 * Static "hunt" challenge type: investigation exercises over a frozen
 * telemetry dataset, scored by the tournament engine.
 *
 * A hunt is a group of challenges sharing one static dataset; EACH FINDING
 * is its own tournament challenge (one short canonical answer per finding),
 * so the existing submit / collusion / rate-limit / scoring machinery works
 * unchanged. A finding's answer is a short canonical string (an IP, a
 * hostname, a username, a tool name); verification derives a per-team HMAC
 * flag from the answer (see generateHuntAnswerFlag in tournament.js) and
 * compares timing-safe, so equality holds iff the answers match after
 * normalization.
 *
 * The canonical answers live in a server-side-only hunt manifest. The web
 * route serves ONLY dataset files (logs, briefing, hints) — never the
 * manifest. This module is the single place that knows where hunts live on
 * disk and what may be served from them.
 */

export const HUNT_MANIFEST_FILENAME = 'manifest.json';
export const HUNT_DATASET_DIRNAME = 'dataset';
/** Flat points per finding: a single verified answer is a fraction of a
 * live exploit challenge, and decay across teams would price the same
 * answer differently depending on solve order for no good reason. */
export const HUNT_FINDING_POINTS = 100;

const HUNT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const FINDING_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

/**
 * Tournament challenge id for one finding. Single canonical derivation,
 * shared by the engine, the web routes, and the tests.
 */
export function huntFindingChallengeId(huntId, findingId) {
  return `hunt-${huntId}-${findingId}`;
}

/**
 * Directory holding the shipped hunt datasets. Resolved relative to this
 * module's real path (Node realpaths symlinked modules on load, and
 * realpathSync covers --preserve-symlinks as well). Operators and tests
 * may point elsewhere with VIGILANTE_HUNTS_DIR.
 */
export function getHuntsDataDir() {
  const override = process.env.VIGILANTE_HUNTS_DIR;
  if (override) return path.resolve(override);
  const engineDir = fs.realpathSync(path.dirname(fileURLToPath(import.meta.url)));
  return path.resolve(engineDir, '..', '..', 'data', 'hunts');
}

export function validateHuntId(huntId) {
  if (typeof huntId !== 'string' || !HUNT_ID_PATTERN.test(huntId)) {
    throw new Error(`Invalid hunt id '${huntId}': expected a DNS label (lowercase letters, digits, and interior dashes, 1-63 chars)`);
  }
  return huntId;
}

/**
 * Validate a parsed hunt manifest. Throws on any shape problem — a hunt
 * with a malformed manifest is never registered (fail closed). Returns the
 * manifest unchanged.
 *
 * Manifest shape:
 * {
 *   id, title, difficulty ('Easy'|'Medium'|'Hard'), stars (1-6),
 *   estimatedMinutes, description,
 *   findings: [{ id, title, question, answer }]  // answer is canonical, server-side only
 * }
 */
export function validateHuntManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Invalid hunt manifest: expected a JSON object');
  }
  validateHuntId(manifest.id);
  if (typeof manifest.title !== 'string' || !manifest.title.trim()) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': title is required`);
  }
  if (!['Easy', 'Medium', 'Hard'].includes(manifest.difficulty)) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': difficulty must be Easy, Medium, or Hard`);
  }
  if (!Number.isInteger(manifest.stars) || manifest.stars < 1 || manifest.stars > 6) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': stars must be an integer 1-6`);
  }
  if (!Number.isInteger(manifest.estimatedMinutes) || manifest.estimatedMinutes < 1) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': estimatedMinutes must be a positive integer`);
  }
  if (typeof manifest.description !== 'string' || !manifest.description.trim()) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': description is required`);
  }
  if (!Array.isArray(manifest.findings) || manifest.findings.length === 0 || manifest.findings.length > 20) {
    throw new Error(`Invalid hunt manifest '${manifest.id}': findings must be a non-empty array (max 20)`);
  }
  const seen = new Set();
  for (const finding of manifest.findings) {
    if (!finding || typeof finding !== 'object') {
      throw new Error(`Invalid hunt manifest '${manifest.id}': each finding must be an object`);
    }
    if (typeof finding.id !== 'string' || !FINDING_ID_PATTERN.test(finding.id)) {
      throw new Error(`Invalid hunt manifest '${manifest.id}': finding ids must be DNS labels`);
    }
    if (seen.has(finding.id)) {
      throw new Error(`Invalid hunt manifest '${manifest.id}': duplicate finding id '${finding.id}'`);
    }
    seen.add(finding.id);
    for (const field of ['title', 'question', 'answer']) {
      if (typeof finding[field] !== 'string' || !finding[field].trim()) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': finding '${finding.id}' requires a non-empty ${field}`);
      }
    }
  }
  return manifest;
}

/**
 * Public metadata for one hunt: everything a participant may see. The
 * canonical answers are stripped — a metadata object must never contain
 * them, and the tests assert exactly that.
 */
export function publicHuntMetadata(manifest) {
  return {
    id: manifest.id,
    title: manifest.title,
    difficulty: manifest.difficulty,
    stars: manifest.stars,
    estimatedMinutes: manifest.estimatedMinutes,
    description: manifest.description,
    findings: manifest.findings.map(f => ({
      id: f.id,
      title: f.title,
      question: f.question,
      challengeId: huntFindingChallengeId(manifest.id, f.id),
      points: HUNT_FINDING_POINTS
    }))
  };
}

/**
 * Load and validate one hunt's manifest (WITH canonical answers). Server
 * side only: never return this to a client, never log it, never persist it
 * in tournament state.
 */
export async function loadHuntManifest(huntId, { huntsDir } = {}) {
  validateHuntId(huntId);
  const base = huntsDir ? path.resolve(huntsDir) : getHuntsDataDir();
  const file = resolvePathInside(base, sanitizePathComponent(huntId), HUNT_MANIFEST_FILENAME);
  let raw;
  try {
    raw = await fsPromises.readFile(file, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Hunt '${huntId}' not found`);
    }
    throw err;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Invalid hunt manifest '${huntId}': not valid JSON`);
  }
  return validateHuntManifest(parsed);
}

/**
 * List every loadable hunt as public metadata. A directory whose manifest
 * is missing or corrupt is skipped with a warning instead of failing the
 * whole list — one broken hunt must not hide the rest. Explicit loads
 * (loadHuntManifest) still fail closed.
 */
export async function listHunts({ huntsDir } = {}) {
  const base = huntsDir ? path.resolve(huntsDir) : getHuntsDataDir();
  let entries;
  try {
    entries = await fsPromises.readdir(base, { withFileTypes: true });
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }
  const hunts = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    try {
      const manifest = await loadHuntManifest(entry.name, { huntsDir: base });
      hunts.push(publicHuntMetadata(manifest));
    } catch (err) {
      logger.warn('HUNT:LOAD', `Skipping hunt '${entry.name}': ${err.message}`);
    }
  }
  hunts.sort((a, b) => a.id.localeCompare(b.id));
  return hunts;
}

/**
 * Relative paths of every servable dataset file for a hunt, sorted.
 * Only files under the hunt's dataset/ directory are ever listed; the
 * manifest lives outside dataset/ and can never appear here.
 */
export async function listHuntDatasetFiles(huntId, { huntsDir } = {}) {
  validateHuntId(huntId);
  const base = huntsDir ? path.resolve(huntsDir) : getHuntsDataDir();
  const datasetDir = resolvePathInside(base, sanitizePathComponent(huntId), HUNT_DATASET_DIRNAME);
  const out = [];
  async function walk(dir, prefix) {
    let entries;
    try {
      entries = await fsPromises.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        throw new Error(`Hunt '${huntId}' has no dataset files`);
      }
      throw err;
    }
    for (const entry of entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await walk(path.join(dir, entry.name), rel);
      } else if (entry.isFile()) {
        out.push(rel);
      }
    }
  }
  await walk(datasetDir, '');
  out.sort();
  return out;
}

const CONTENT_TYPES = {
  '.md': 'text/markdown',
  '.jsonl': 'text/plain',
  '.log': 'text/plain',
  '.csv': 'text/plain',
  '.txt': 'text/plain',
  '.yaml': 'text/yaml',
  '.yml': 'text/yaml',
  '.json': 'application/json'
};

export function getHuntDatasetFileContentType(relPath) {
  return CONTENT_TYPES[path.extname(relPath).toLowerCase()] || 'application/octet-stream';
}

/**
 * Read one dataset file for serving. Path containment is enforced by
 * resolvePathInside (absolute paths and '..' escapes throw); the manifest
 * is refused by name as defense in depth — even if a hunt ever shipped a
 * dataset/manifest.json, it would never be served.
 */
export async function readHuntDatasetFile(huntId, relPath, { huntsDir } = {}) {
  validateHuntId(huntId);
  if (typeof relPath !== 'string' || !relPath || relPath.includes('\0')) {
    throw new Error('A dataset file path is required');
  }
  if (path.basename(relPath) === HUNT_MANIFEST_FILENAME) {
    throw new Error(`Dataset file '${relPath}' is not served`);
  }
  const base = huntsDir ? path.resolve(huntsDir) : getHuntsDataDir();
  const datasetDir = resolvePathInside(base, sanitizePathComponent(huntId), HUNT_DATASET_DIRNAME);
  const file = resolvePathInside(datasetDir, relPath);
  let content;
  try {
    content = await fsPromises.readFile(file, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Dataset file '${relPath}' not found in hunt '${huntId}'`);
    }
    throw err;
  }
  return { relPath, contentType: getHuntDatasetFileContentType(relPath), content };
}
