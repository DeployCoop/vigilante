import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { logger } from '../utils/logger.js';
import { getVigilanteConfigDir, resolvePathInside, sanitizePathComponent } from './config.js';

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
/** Flat points per verified response action: effecting containment is
 * worth more than naming the IOC, and like findings it does not decay. */
export const HUNT_RESPONSE_POINTS = 150;
/** Response action kinds the verifier (engine/hunt-response.js) knows
 * how to check against real state. Anything else fails validation. */
export const HUNT_RESPONSE_KINDS = ['revoke-key', 'isolate-pod', 'block-domain', 'block-ip'];

const HUNT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const FINDING_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

/**
 * Seeded IOCs: a manifest may declare `seedTokens` — placeholders such as
 * {{EXFIL_DOMAIN}} that appear in finding answers and dataset files. With
 * no seed in force, every placeholder resolves to its declared canonical
 * value and the hunt is byte-identical to the shipped dataset. With a
 * seed, each placeholder resolves to a deterministic seed-derived value
 * (same seed + hunt + token = same value on every surface and restart),
 * so answers copied from another event — or from the public repo — stop
 * working, while the dataset evidence and the answer key stay in sync
 * because both are substituted from the same derivation.
 *
 * Seed resolution (resolveHuntSeed): $VIGILANTE_HUNT_SEED when set
 * (empty string forces unseeded), else the sidecar file the web
 * tournament server generates once per event
 * (<configDir>/ctf-hunt-seed.json, 0600), else unseeded. The seed is
 * server-side only: it never appears in public metadata, dataset files,
 * or exported tournament state.
 */
export const HUNT_SEED_ENV = 'VIGILANTE_HUNT_SEED';
export const HUNT_SEED_FILENAME = 'ctf-hunt-seed.json';
const SEED_TOKEN_PATTERN = /^\{\{([A-Z][A-Z0-9_]*)\}\}$/;
const SEED_PLACEHOLDER_PATTERN = /\{\{([A-Z][A-Z0-9_]*)(?:\|b64frag:(\d+))?\}\}/g;
const SEED_TOKEN_KINDS = ['domain', 'ip', 'token', 'hostname'];

/**
 * Tournament challenge id for one finding. Single canonical derivation,
 * shared by the engine, the web routes, and the tests.
 */
export function huntFindingChallengeId(huntId, findingId) {
  return `hunt-${huntId}-${findingId}`;
}

/**
 * Tournament challenge id for one response action. Same namespace as
 * findings — manifest validation forbids an action id colliding with a
 * finding id, so the two can never clash.
 */
export function huntResponseChallengeId(huntId, actionId) {
  return `hunt-${huntId}-${actionId}`;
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
 *   findings: [{ id, title, question, answer }],  // answer is canonical, server-side only
 *   seedTokens?: [{ token: '{{NAME}}', kind, canonical, format?, range?,
 *                   base64Fragments? }],
 *   response?: { actions: [{ id, title, kind, target, points? }] }
 *     // live-phase containment actions; target is server-side only (it is
 *     // usually a seeded IOC, i.e. a finding answer) and may carry seed
 *     // placeholders. Verified by engine/hunt-response.js.
 * }
 *
 * Seed-token placeholders may appear in finding answers and dataset
 * files only — never in public fields (title/description/question),
 * where substitution would leak the seeded answer into metadata and
 * challenge descriptions. Validation fails closed on any violation.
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
  const declaredSeedTokens = validateSeedTokens(manifest);
  validateResponsePhase(manifest, declaredSeedTokens);
  return manifest;
}

function strippedBase64Length(value) {
  return Buffer.from(value, 'utf8').toString('base64').replace(/=+$/, '').length;
}

function validateSeedTokens(manifest) {
  const declared = new Map();
  if (manifest.seedTokens !== undefined) {
    if (!Array.isArray(manifest.seedTokens) || manifest.seedTokens.length > 20) {
      throw new Error(`Invalid hunt manifest '${manifest.id}': seedTokens must be an array (max 20)`);
    }
    for (const entry of manifest.seedTokens) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': each seedToken must be an object`);
      }
      const match = typeof entry.token === 'string' ? entry.token.match(SEED_TOKEN_PATTERN) : null;
      if (!match) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken token must look like {{NAME}}`);
      }
      const name = match[1];
      if (declared.has(name)) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': duplicate seedToken '${entry.token}'`);
      }
      if (!SEED_TOKEN_KINDS.includes(entry.kind)) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' kind must be one of ${SEED_TOKEN_KINDS.join(', ')}`);
      }
      if (typeof entry.canonical !== 'string' || !entry.canonical.trim()) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' requires a non-empty canonical value`);
      }
      if (entry.format !== undefined) {
        if (entry.kind !== 'token' || typeof entry.format !== 'string' || !entry.format) {
          throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' format is only valid for kind 'token'`);
        }
        // Every {...} group must be a known expansion; literal braces in
        // a format would collide with placeholder syntax.
        const groups = entry.format.match(/\{[^{}]*\}/g) || [];
        for (const group of groups) {
          if (!/^\{(hex|digits|lower|upper):[1-9]\d*\}$/.test(group)) {
            throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' format group '${group}' is not {hex:N}, {digits:N}, {lower:N}, or {upper:N}`);
          }
        }
        if (entry.format.replace(/\{(hex|digits|lower|upper):[1-9]\d*\}/g, '').match(/[{}]/)) {
          throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' format contains stray braces`);
        }
      }
      if (entry.range !== undefined) {
        const ok = entry.kind === 'ip' && Array.isArray(entry.range) && entry.range.length === 2 &&
          entry.range.every(n => Number.isInteger(n) && n >= 1 && n <= 254) &&
          entry.range[1] - entry.range[0] >= 1;
        if (!ok) {
          throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' range must be [lo, hi] last-octet bounds (kind 'ip' only, span at least 2)`);
        }
      }
      if (entry.kind === 'ip' && !/^\d{1,3}(\.\d{1,3}){3}$/.test(entry.canonical)) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' canonical must be an IPv4 address`);
      }
      if (entry.base64Fragments !== undefined) {
        const frags = entry.base64Fragments;
        const ok = entry.kind === 'token' && Array.isArray(frags) && frags.length > 0 &&
          frags.every(n => Number.isInteger(n) && n > 0) &&
          frags.reduce((a, b) => a + b, 0) === strippedBase64Length(entry.canonical);
        if (!ok) {
          throw new Error(`Invalid hunt manifest '${manifest.id}': seedToken '${entry.token}' base64Fragments must be positive lengths summing to the stripped base64 length of the canonical value (kind 'token' only)`);
        }
      }
      declared.set(name, entry);
    }
  }
  // Placeholders are reserved syntax: banned from public fields (where
  // substitution would leak answers), and every placeholder used in an
  // answer must be declared (a typo must fail closed, not score wrong).
  const responseTitles = Array.isArray(manifest.response?.actions)
    ? manifest.response.actions.map(a => (a && typeof a.title === 'string' ? a.title : ''))
    : [];
  const publicFields = [manifest.title, manifest.description,
    ...manifest.findings.flatMap(f => [f.title, f.question]),
    ...responseTitles];
  for (const text of publicFields) {
    if (/\{\{[A-Z][A-Z0-9_]*(?:\|b64frag:\d+)?\}\}/.test(text)) {
      throw new Error(`Invalid hunt manifest '${manifest.id}': seed placeholders must not appear in title, description, or finding title/question`);
    }
  }
  for (const finding of manifest.findings) {
    for (const m of finding.answer.matchAll(SEED_PLACEHOLDER_PATTERN)) {
      if (m[2] !== undefined) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': finding '${finding.id}' answer must not use a b64frag placeholder`);
      }
      if (!declared.has(m[1])) {
        throw new Error(`Invalid hunt manifest '${manifest.id}': finding '${finding.id}' answer uses undeclared seedToken {{${m[1]}}}`);
      }
    }
  }
  return declared;
}

const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;
const DOMAIN_PATTERN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

/**
 * Validate the optional response phase: containment actions a team must
 * effect in real state (or have operator-attested) after the findings.
 * Fail closed on any shape problem, exactly like findings. Targets are
 * server-side only and may carry declared seed placeholders (no b64frag);
 * a pure-placeholder target's token kind must match the action kind, and
 * a literal target must have the shape its kind implies — a block-ip
 * action pointing at a hostname could never verify and must not ship.
 */
function validateResponsePhase(manifest, declaredSeedTokens) {
  if (manifest.response === undefined) return;
  const fail = (msg) => {
    throw new Error(`Invalid hunt manifest '${manifest.id}': response ${msg}`);
  };
  if (!manifest.response || typeof manifest.response !== 'object' || Array.isArray(manifest.response)) {
    fail('must be an object with an actions array');
  }
  const actions = manifest.response.actions;
  if (!Array.isArray(actions) || actions.length === 0 || actions.length > 10) {
    fail('actions must be a non-empty array (max 10)');
  }
  const findingIds = new Set(manifest.findings.map(f => f.id));
  const seen = new Set();
  for (const action of actions) {
    if (!action || typeof action !== 'object' || Array.isArray(action)) {
      fail('each action must be an object');
    }
    if (typeof action.id !== 'string' || !FINDING_ID_PATTERN.test(action.id)) {
      fail('action ids must be DNS labels');
    }
    if (seen.has(action.id)) fail(`duplicate action id '${action.id}'`);
    if (findingIds.has(action.id)) {
      fail(`action id '${action.id}' collides with a finding id (shared challenge-id namespace)`);
    }
    seen.add(action.id);
    if (typeof action.title !== 'string' || !action.title.trim()) {
      fail(`action '${action.id}' requires a non-empty title`);
    }
    if (!HUNT_RESPONSE_KINDS.includes(action.kind)) {
      fail(`action '${action.id}' kind must be one of ${HUNT_RESPONSE_KINDS.join(', ')}`);
    }
    if (typeof action.target !== 'string' || !action.target.trim()) {
      fail(`action '${action.id}' requires a non-empty target`);
    }
    if (action.points !== undefined &&
        (!Number.isInteger(action.points) || action.points < 1 || action.points > 1000)) {
      fail(`action '${action.id}' points must be an integer 1-1000`);
    }
    for (const m of action.target.matchAll(SEED_PLACEHOLDER_PATTERN)) {
      if (m[2] !== undefined) {
        fail(`action '${action.id}' target must not use a b64frag placeholder`);
      }
      if (!declaredSeedTokens.has(m[1])) {
        fail(`action '${action.id}' target uses undeclared seedToken {{${m[1]}}}`);
      }
    }
    const pure = action.target.match(SEED_TOKEN_PATTERN);
    if (pure) {
      const tokenKind = declaredSeedTokens.get(pure[1]).kind;
      const expected = { 'block-ip': 'ip', 'block-domain': 'domain' }[action.kind];
      if (expected && tokenKind !== expected) {
        fail(`action '${action.id}' is ${action.kind} but its target token {{${pure[1]}}} is kind '${tokenKind}'`);
      }
    } else if (!action.target.includes('{{')) {
      if (action.kind === 'block-ip' && !IPV4_PATTERN.test(action.target.trim())) {
        fail(`action '${action.id}' is block-ip but its literal target is not an IPv4 address`);
      }
      if (action.kind === 'block-domain' && !DOMAIN_PATTERN.test(action.target.trim())) {
        fail(`action '${action.id}' is block-domain but its literal target is not a domain`);
      }
    }
  }
}

/**
 * Deterministic byte stream for one (seed, hunt, token) triple. SHA-256
 * over the triple, rehashed with a counter when more bytes are needed —
 * stable across processes, restarts, and surfaces, with no stored state.
 */
function seedByteStream(seed, huntId, token) {
  let counter = 0;
  let buffer = Buffer.alloc(0);
  let offset = 0;
  return function take(n) {
    const out = [];
    while (out.length < n) {
      if (offset >= buffer.length) {
        buffer = crypto.createHash('sha256')
          .update(`${seed}\0${huntId}\0${token}\0${counter++}`)
          .digest();
        offset = 0;
      }
      const chunk = buffer.subarray(offset, offset + (n - out.length));
      offset += chunk.length;
      out.push(...chunk);
    }
    return Buffer.from(out);
  };
}

const SEED_DOMAIN_WORDS_A = ['metrics', 'telemetry', 'analytics', 'sync', 'ingest', 'beacon', 'relay', 'collector'];
const SEED_DOMAIN_WORDS_B = ['hub', 'pipe', 'sync', 'node', 'gate', 'link', 'port', 'dock'];
const SEED_HOST_WORDS = ['agent', 'worker', 'runner', 'node', 'host', 'svc'];

/**
 * Derive the seeded value for one seedToken. Every kind preserves the
 * canonical value's shape where the dataset depends on it: domains stay
 * under .example (fictional, never visitable), IPs keep their first
 * three octets, tokens keep their exact length (so base64 fragment
 * layouts hold). The derived value is guaranteed to differ from the
 * canonical — a seed that reproduced the shipped IOC would defeat the
 * purpose.
 */
export function deriveSeededValue(huntId, seedToken, seed) {
  const take = seedByteStream(seed, huntId, seedToken.token);
  const pick = (list) => list[take(1)[0] % list.length];
  const hex = (bytes) => take(bytes).toString('hex');
  let value;
  switch (seedToken.kind) {
    case 'domain': {
      do {
        value = `${pick(SEED_DOMAIN_WORDS_A)}-${pick(SEED_DOMAIN_WORDS_B)}-${hex(2)}.example`;
      } while (value === seedToken.canonical);
      return value;
    }
    case 'hostname': {
      const dot = seedToken.canonical.indexOf('.');
      const suffix = dot === -1 ? '' : seedToken.canonical.slice(dot);
      do {
        value = `${pick(SEED_HOST_WORDS)}-${hex(2)}${suffix}`;
      } while (value === seedToken.canonical);
      return value;
    }
    case 'ip': {
      const octets = seedToken.canonical.split('.');
      const [lo, hi] = seedToken.range || [2, 254];
      const span = hi - lo + 1;
      let last = lo + (take(2).readUInt16BE(0) % span);
      if (last === Number(octets[3])) last = lo + ((last - lo + 1) % span);
      return [...octets.slice(0, 3), String(last)].join('.');
    }
    case 'token': {
      if (seedToken.format) {
        value = seedToken.format.replace(/\{(hex|digits|lower|upper):([1-9]\d*)\}/g, (_, kind, count) => {
          const n = Number(count);
          if (kind === 'hex') return hex(Math.ceil(n / 2)).slice(0, n);
          const alphabet = kind === 'digits' ? '0123456789'
            : kind === 'lower' ? 'abcdefghijklmnopqrstuvwxyz'
            : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
          return [...take(n)].map(b => alphabet[b % alphabet.length]).join('');
        });
      } else {
        // Shape-preserving fallback: punctuation kept, character classes
        // preserved, length exact. A format is preferred when a prefix
        // must survive verbatim.
        value = [...seedToken.canonical].map((ch) => {
          if (/[0-9a-f]/.test(ch)) return '0123456789abcdef'[take(1)[0] % 16];
          if (/[0-9]/.test(ch)) return String(take(1)[0] % 10);
          if (/[a-z]/.test(ch)) return 'abcdefghijklmnopqrstuvwxyz'[take(1)[0] % 26];
          if (/[A-Z]/.test(ch)) return 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[take(1)[0] % 26];
          return ch;
        }).join('');
      }
      if (value === seedToken.canonical) {
        // Astronomically unlikely, but a seeded value equal to the
        // canonical must never ship: flip the last hex/digit character.
        value = value.replace(/[0-9a-f](?=[^0-9a-f]*$)/, c => (c === '0' ? '1' : '0'));
      }
      return value;
    }
    default:
      throw new Error(`Unknown seedToken kind '${seedToken.kind}'`);
  }
}

function seededValues(manifest, seed) {
  const values = new Map();
  for (const entry of manifest.seedTokens || []) {
    const name = entry.token.match(SEED_TOKEN_PATTERN)[1];
    values.set(name, seed ? deriveSeededValue(manifest.id, entry, seed) : entry.canonical);
  }
  return values;
}

/**
 * Substitute seed placeholders in one text (a finding answer or a dataset
 * file's contents). {{NAME}} resolves to the seeded (or canonical) value;
 * {{NAME|b64frag:i}} resolves to fragment i of the value's stripped
 * base64, chunked by the token's declared base64Fragments — so a dataset
 * that carries a credential as DNS-label fragments re-encodes coherently
 * under seeding and reassembles to the seeded answer. Unknown or
 * unresolved placeholders throw: serving a raw placeholder would be a
 * silent authoring bug.
 */
export function substituteHuntSeedText(manifest, seed, text) {
  const values = seededValues(manifest, seed);
  const byName = new Map((manifest.seedTokens || []).map(e => [e.token.match(SEED_TOKEN_PATTERN)[1], e]));
  const out = String(text).replace(SEED_PLACEHOLDER_PATTERN, (whole, name, fragIndex) => {
    const entry = byName.get(name);
    if (!entry) {
      throw new Error(`Hunt '${manifest.id}' dataset uses undeclared seed placeholder {{${name}}}`);
    }
    const value = values.get(name);
    if (fragIndex === undefined) return value;
    const frags = entry.base64Fragments;
    const i = Number(fragIndex);
    if (!frags || i >= frags.length) {
      throw new Error(`Hunt '${manifest.id}' dataset uses b64frag:${i} but seedToken ${entry.token} declares ${frags ? frags.length : 0} fragments`);
    }
    const stripped = Buffer.from(value, 'utf8').toString('base64').replace(/=+$/, '');
    const start = frags.slice(0, i).reduce((a, b) => a + b, 0);
    return stripped.slice(start, start + frags[i]);
  });
  if (/\{\{[A-Z][A-Z0-9_]*(?:\|b64frag:\d+)?\}\}/.test(out)) {
    throw new Error(`Hunt '${manifest.id}' has an unresolved seed placeholder after substitution`);
  }
  return out;
}

/**
 * Apply seeding to a validated raw manifest: answers substituted
 * (seed-derived, or canonical when seed is null), seedTokens stripped.
 * The result is a plain manifest registerHunt accepts unchanged — the
 * tournament engine never learns seeding exists.
 */
export function seedHuntManifest(manifest, seed) {
  const valid = validateHuntManifest(manifest);
  const seeded = JSON.parse(JSON.stringify(valid));
  for (const finding of seeded.findings) {
    finding.answer = substituteHuntSeedText(valid, seed || null, finding.answer);
  }
  for (const action of seeded.response?.actions || []) {
    action.target = substituteHuntSeedText(valid, seed || null, action.target);
    action.points = action.points ?? HUNT_RESPONSE_POINTS;
  }
  delete seeded.seedTokens;
  return seeded;
}

export function getHuntSeedFilePath() {
  return path.join(getVigilanteConfigDir(), HUNT_SEED_FILENAME);
}

/**
 * Resolve the hunt seed in force: $VIGILANTE_HUNT_SEED when set (empty
 * string forces unseeded, overriding any sidecar), else the persisted
 * sidecar, else null (unseeded canonical). A corrupt sidecar throws —
 * silently reverting to canonical answers mid-event would desync the
 * answer key from already-served seeded evidence.
 */
export function resolveHuntSeed() {
  const env = process.env[HUNT_SEED_ENV];
  if (env !== undefined) return env === '' ? null : env;
  let raw;
  try {
    raw = fs.readFileSync(getHuntSeedFilePath(), 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Hunt seed file ${getHuntSeedFilePath()} is not valid JSON; fix or remove it (refusing to guess a seed)`);
  }
  if (!parsed || typeof parsed.seed !== 'string' || !parsed.seed) {
    throw new Error(`Hunt seed file ${getHuntSeedFilePath()} has no seed; fix or remove it (refusing to guess a seed)`);
  }
  return parsed.seed;
}

/**
 * Ensure a seed exists for this event: env wins, an existing sidecar is
 * reused, otherwise one is generated and persisted (atomic tmp+rename,
 * 0600) so every surface — web registration, dataset serving, CLI, MCP —
 * derives the same IOCs across restarts. Called by the web tournament
 * server before it registers hunts. Returns the seed in force (null when
 * the operator forced unseeded via an empty env var).
 */
export function ensureHuntSeed() {
  const existing = resolveHuntSeed();
  if (existing || process.env[HUNT_SEED_ENV] !== undefined) return existing;
  const seed = crypto.randomBytes(32).toString('hex');
  const file = getHuntSeedFilePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, JSON.stringify({ seed, createdAt: new Date().toISOString() }) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file);
  fs.chmodSync(file, 0o600);
  logger.info('HUNT:SEED', `Generated hunt seed for this event (persisted to ${file})`);
  return seed;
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
    })),
    // Response actions are public as declarations (what to effect, what
    // it is worth) but their targets are not: a target is usually a
    // seeded IOC — i.e. a finding answer — and stays server-side.
    response: manifest.response
      ? {
          actions: manifest.response.actions.map(a => ({
            id: a.id,
            title: a.title,
            kind: a.kind,
            challengeId: huntResponseChallengeId(manifest.id, a.id),
            points: a.points ?? HUNT_RESPONSE_POINTS
          }))
        }
      : null
  };
}

/**
 * Load and validate one hunt's raw manifest (WITH canonical answers and
 * seedTokens, placeholders unresolved). Internal: public loaders return
 * the seeded form so no surface can accidentally score or serve the
 * canonical IOCs while another surface serves seeded ones.
 */
async function loadRawHuntManifest(huntId, { huntsDir } = {}) {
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
 * Load one hunt's manifest with seed placeholders resolved (WITH answers).
 * Server side only: never return this to a client, never log it, never
 * persist it in tournament state. Seed resolution: an explicit `seed`
 * option wins (null forces unseeded canonical); otherwise
 * resolveHuntSeed() decides (env, then persisted sidecar, else unseeded).
 */
export async function loadHuntManifest(huntId, { huntsDir, seed } = {}) {
  const raw = await loadRawHuntManifest(huntId, { huntsDir });
  return seedHuntManifest(raw, seed === undefined ? resolveHuntSeed() : seed);
}

/**
 * List every loadable hunt as public metadata. A directory whose manifest
 * is missing or corrupt is skipped with a warning instead of failing the
 * whole list — one broken hunt must not hide the rest. Explicit loads
 * (loadHuntManifest) still fail closed.
 */
export async function listHunts({ huntsDir, seed } = {}) {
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
      const manifest = await loadHuntManifest(entry.name, { huntsDir: base, seed });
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
 * dataset/manifest.json, it would never be served. Seed placeholders in
 * the file contents are substituted with the same seed resolution the
 * answer key uses, so served evidence always matches the answers in
 * force (canonical when unseeded, byte-identical to the shipped file).
 */
export async function readHuntDatasetFile(huntId, relPath, { huntsDir, seed } = {}) {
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
  const rawManifest = await loadRawHuntManifest(huntId, { huntsDir });
  const substituted = substituteHuntSeedText(
    rawManifest,
    seed === undefined ? resolveHuntSeed() : seed,
    content
  );
  return { relPath, contentType: getHuntDatasetFileContentType(relPath), content: substituted };
}
