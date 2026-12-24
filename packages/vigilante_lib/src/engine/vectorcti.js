/**
 * VIGILANTE Local Offline CTI Lexical Search (hash-ngram)
 *
 * This is NOT semantic search and uses no learned embeddings: text is
 * hashed (FNV-1a) into fixed buckets by token + character-trigram, so
 * synonyms do not match and unrelated tokens collide. Results are a
 * lexical-similarity heuristic over a small built-in corpus and are
 * labelled `method: 'hash-ngram'`, `synthetic: true`, `runner: 'none'`
 * (Rule 4) so no caller can present them as model output or as a
 * confidence estimate.
 */

import { logger } from '../utils/logger.js';

export const VECTORCTI_METHOD = 'hash-ngram';
const MIN_DIMENSIONS = 8;
const MAX_DIMENSIONS = 4096;
const MAX_LIMIT = 100;

/**
 * Deterministic string hash for vector dimension bucket mapping (FNV-1a 32-bit)
 * @param {string} str
 * @returns {number} 32-bit unsigned integer
 */
function fnv1aHash(str) {
  let hash = 2166136261;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function validateDimensions(dimensions) {
  if (!Number.isInteger(dimensions) || dimensions < MIN_DIMENSIONS || dimensions > MAX_DIMENSIONS) {
    throw new RangeError(
      `dimensions must be an integer between ${MIN_DIMENSIONS} and ${MAX_DIMENSIONS}, got ${dimensions}`
    );
  }
  return dimensions;
}

/**
 * Generate a hash-ngram vector from text using token + trigram hashing.
 * @param {string} text - Input query or threat description
 * @param {number} dimensions - Number of hash buckets (default: 128, range 8-4096)
 * @returns {Float64Array} Unit L2-normalized vector (all-zero for empty text)
 */
export function generateLocalEmbedding(text = '', dimensions = 128) {
  validateDimensions(dimensions);
  const vector = new Float64Array(dimensions);
  if (!text || typeof text !== 'string') {
    return vector;
  }

  const clean = text.toLowerCase().replace(/[^a-z0-9_\-\s]/g, ' ');
  const tokens = clean.split(/\s+/).filter(Boolean);

  for (const token of tokens) {
    vector[fnv1aHash(token) % dimensions] += 2.0;
    if (token.length >= 3) {
      for (let i = 0; i <= token.length - 3; i++) {
        vector[fnv1aHash(token.substring(i, i + 3)) % dimensions] += 0.5;
      }
    }
  }

  let norm = 0;
  for (let i = 0; i < dimensions; i++) {
    norm += vector[i] * vector[i];
  }
  norm = Math.sqrt(norm);
  if (norm > 0) {
    for (let i = 0; i < dimensions; i++) {
      vector[i] /= norm;
    }
  }
  return vector;
}

/**
 * Cosine similarity between two vectors.
 * @param {Float64Array|Array<number>} vecA
 * @param {Float64Array|Array<number>} vecB
 * @returns {number} Cosine similarity in range [-1.0, 1.0]; 0 for
 *   missing/mismatched/zero vectors or non-finite components.
 */
export function cosineSimilarity(vecA, vecB) {
  if (!vecA || !vecB || vecA.length !== vecB.length || vecA.length === 0) return 0;

  let dotProduct = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < vecA.length; i++) {
    if (!Number.isFinite(vecA[i]) || !Number.isFinite(vecB[i])) return 0;
    dotProduct += vecA[i] * vecB[i];
    normA += vecA[i] * vecA[i];
    normB += vecB[i] * vecB[i];
  }

  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom === 0) return 0;
  const sim = dotProduct / denom;
  return Number(Math.max(-1, Math.min(1, sim)).toFixed(4));
}

// Built-in offline corpus of MITRE ATT&CK techniques (9 entries; this is
// the entire searchable set, not a live CTI feed).
const BUILTIN_THREAT_CORPUS = [
  {
    id: 'T1059.004',
    name: 'Unix Shell',
    tactic: 'Execution',
    tacticId: 'TA0002',
    description: 'Adversary executes interactive bash, sh, or zsh commands in container workloads or web pods.'
  },
  {
    id: 'T1003.001',
    name: 'LSASS Memory Dumping',
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    description: 'Adversaries dump process memory of LSASS or in-memory credentials via unlinked binaries or procdump.'
  },
  {
    id: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactic: 'Lateral Movement',
    tacticId: 'TA0008',
    description: 'Lateral movement over port 445 SMB, administrative file shares, and PsExec remote service creation.'
  },
  {
    id: 'T1071.001',
    name: 'Web Protocols C2 Beaconing',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    description: 'Adversary uses periodic HTTP or HTTPS beacons with jitter to communicate with external command and control servers.'
  },
  {
    id: 'T1486',
    name: 'Data Encrypted for Impact',
    tactic: 'Impact',
    tacticId: 'TA0040',
    description: 'Ransomware encryption of target filesystems, databases, and mounted volumes causing high entropy and data lockout.'
  },
  {
    id: 'T1078',
    name: 'Valid Accounts & Cloud Credentials',
    tactic: 'Initial Access',
    tacticId: 'TA0001',
    description: 'Compromised cloud access keys, AWS STS tokens, Kubernetes service accounts, and GitHub personal access tokens.'
  },
  {
    id: 'T1574.006',
    name: 'Dynamic Linker Hijacking',
    tactic: 'Persistence',
    tacticId: 'TA0003',
    description: 'Rootkit hijacking using ld.so.preload to inject malicious shared libraries into target processes.'
  },
  {
    id: 'T1611',
    name: 'Escape to Host',
    tactic: 'Privilege Escalation',
    tacticId: 'TA0004',
    description: 'Container breakout to underlying Kubernetes node via privileged container, cgroups abuse, or nsenter.'
  },
  {
    id: 'T1071.004',
    name: 'DNS Data Exfiltration Tunneling',
    tactic: 'Exfiltration',
    tacticId: 'TA0010',
    description: 'Covert data exfiltration using high-entropy encoded DNS subdomains and TXT query channels.'
  }
];

let cachedIndexedCatalog = null;

function buildCatalog() {
  if (!cachedIndexedCatalog) {
    cachedIndexedCatalog = BUILTIN_THREAT_CORPUS.map(item => Object.freeze({
      ...item,
      method: VECTORCTI_METHOD,
      synthetic: true,
      runner: 'none',
      embedding: generateLocalEmbedding(`${item.id} ${item.name} ${item.tactic} ${item.description}`)
    }));
    Object.freeze(cachedIndexedCatalog);
    logger.info('VECTORCTI', `Initialized hash-ngram catalog with ${cachedIndexedCatalog.length} threat models.`);
  }
  return cachedIndexedCatalog;
}

/**
 * Vectorized offline catalog. Returns fresh copies (array, entries, and
 * embeddings) on every call: mutating a returned catalog cannot poison
 * the cached index or later searches (B-67).
 * @returns {Array<Object>} Catalog copies, each labelled synthetic/hash-ngram
 */
export function initSemanticThreatCatalog() {
  return buildCatalog().map(item => ({
    ...item,
    embedding: Float64Array.from(item.embedding)
  }));
}

function validateSearchOptions(options) {
  const opts = options ?? {};
  if (typeof opts !== 'object' || Array.isArray(opts)) {
    throw new TypeError('semanticThreatSearch options must be an object');
  }
  // `topK` is the alias the Ink CLI and MCP schema pass; honour it
  // instead of silently ignoring it. Conflicting limit/topK is an error.
  if (opts.limit != null && opts.topK != null && opts.limit !== opts.topK) {
    throw new TypeError(`Conflicting limit (${opts.limit}) and topK (${opts.topK}); pass only one`);
  }
  const limit = opts.limit ?? opts.topK ?? 5;
  if (!Number.isInteger(limit) || limit < 0 || limit > MAX_LIMIT) {
    throw new RangeError(`limit/topK must be an integer between 0 and ${MAX_LIMIT}, got ${limit}`);
  }
  const minSimilarity = opts.minSimilarity ?? 0.10;
  if (typeof minSimilarity !== 'number' || !Number.isFinite(minSimilarity) || minSimilarity < -1 || minSimilarity > 1) {
    throw new RangeError(`minSimilarity must be a finite number between -1 and 1, got ${minSimilarity}`);
  }
  return { limit, minSimilarity };
}

/**
 * Lexical hash-ngram search over the built-in corpus. The score is the
 * cosine similarity of hash buckets — a ranking heuristic, not a
 * confidence percentage (the old `confidencePercent` field is dropped).
 * @param {string} queryText - e.g. "dumped memory credentials filelessly"
 * @param {Object} [options] - { limit|topK: 5, minSimilarity: 0.10 }
 * @returns {Array<Object>} Ranked matches, each labelled
 *   method:'hash-ngram', synthetic:true, runner:'none'
 */
export function semanticThreatSearch(queryText = '', options = {}) {
  const { limit, minSimilarity } = validateSearchOptions(options);
  if (typeof queryText !== 'string' || queryText.trim() === '' || limit === 0) {
    return [];
  }
  const catalog = buildCatalog();
  const queryEmbedding = generateLocalEmbedding(queryText);

  return catalog
    .map(item => {
      const sim = cosineSimilarity(queryEmbedding, item.embedding);
      return {
        id: item.id,
        name: item.name,
        tactic: item.tactic,
        tacticId: item.tacticId,
        description: item.description,
        similarityScore: sim,
        similarity: sim,
        method: VECTORCTI_METHOD,
        synthetic: true,
        runner: 'none'
      };
    })
    .filter(item => item.similarityScore >= minSimilarity)
    .sort((a, b) => b.similarityScore - a.similarityScore)
    .slice(0, limit);
}
