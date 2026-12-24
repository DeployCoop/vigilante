import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { load as yamlLoad } from 'js-yaml';
import { logger } from '../utils/logger.js';
import { resolvePathInside, sanitizePathComponent } from './config.js';
import { SIGMA_FIELD_MAPPINGS } from './sigma.js';

/**
 * Detection-rule authoring challenges.
 *
 * A player submits a deliberately small Sigma subset. The server grades it
 * against a held-out, synthetic event set and returns aggregate metrics
 * only. Challenge definitions (including held-out events) are server-side
 * data; public metadata contains the brief and labelled training events,
 * never held-out events. Tournament state likewise stores only the
 * challenge record and solve outcome, never a submitted rule.
 */

export const DETECTION_CHALLENGE_FILENAME = 'challenge.json';
export const DETECTION_POINTS = 300;
export const DETECTION_RULE_MAX_BYTES = 16 * 1024;
export const DETECTION_RULE_MAX_DEPTH = 8;

const DETECTION_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;
const SELECTION_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const FIELD_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_.-]{0,127}$/;
const SUPPORTED_MODIFIERS = new Set(['contains', 'startswith', 'endswith']);
const SUPPORTED_LOGSOURCE_KEYS = new Set(['product', 'service', 'category']);
const SUPPORTED_TOP_LEVEL_KEYS = new Set([
  'title', 'id', 'status', 'description', 'author', 'date', 'modified',
  'references', 'tags', 'falsepositives', 'level', 'logsource', 'detection'
]);

export class DetectionRuleError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DetectionRuleError';
    this.code = 'DETECTION_RULE_INVALID';
  }
}

function invalidRule(message) {
  throw new DetectionRuleError(message);
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

export function detectionChallengeId(detectionId) {
  return `detection-${detectionId}`;
}

export function getDetectionsDataDir() {
  const override = process.env.VIGILANTE_DETECTIONS_DIR;
  if (override) return path.resolve(override);
  const engineDir = fs.realpathSync(path.dirname(fileURLToPath(import.meta.url)));
  return path.resolve(engineDir, '..', '..', 'data', 'detections');
}

export function validateDetectionId(detectionId) {
  if (typeof detectionId !== 'string' || !DETECTION_ID_PATTERN.test(detectionId)) {
    throw new Error(`Invalid detection challenge id '${detectionId}': expected a DNS label (lowercase letters, digits, and interior dashes, 1-63 chars)`);
  }
  return detectionId;
}

function validateEventSet(challengeId, field, events, { min, max }) {
  if (!Array.isArray(events) || events.length < min || events.length > max) {
    throw new Error(`Invalid detection challenge '${challengeId}': ${field} must be an array of ${min}-${max} labelled events`);
  }
  let malicious = 0;
  let benign = 0;
  for (const [index, entry] of events.entries()) {
    if (!isPlainObject(entry) || !['malicious', 'benign'].includes(entry.label) || !isPlainObject(entry.event)) {
      throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}] must be { label: 'malicious'|'benign', event: {...} }`);
    }
    if (entry.label === 'malicious') malicious += 1;
    else benign += 1;
    const fields = Object.entries(entry.event);
    if (fields.length === 0 || fields.length > 64) {
      throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}].event must contain 1-64 fields`);
    }
    for (const [key, value] of fields) {
      if (!FIELD_NAME_PATTERN.test(key)) {
        throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}].event has invalid field '${key}'`);
      }
      if (!['string', 'number', 'boolean'].includes(typeof value) && value !== null) {
        throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}].event.${key} must be a scalar`);
      }
      if (typeof value === 'string' && value.length > 2048) {
        throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}].event.${key} is too long`);
      }
      if (typeof value === 'number' && !Number.isFinite(value)) {
        throw new Error(`Invalid detection challenge '${challengeId}': ${field}[${index}].event.${key} must be finite`);
      }
    }
  }
  if (malicious === 0 || benign === 0) {
    throw new Error(`Invalid detection challenge '${challengeId}': ${field} must contain both malicious and benign events`);
  }
}

/**
 * Validate a server-side detection challenge definition. Fail closed on
 * any shape problem: a malformed held-out set must never become a free or
 * impossible solve. Definitions are synthetic by construction and must say
 * so explicitly.
 */
export function validateDetectionChallenge(definition) {
  if (!isPlainObject(definition)) {
    throw new Error('Invalid detection challenge: expected a JSON object');
  }
  validateDetectionId(definition.id);
  for (const field of ['title', 'description', 'brief']) {
    if (typeof definition[field] !== 'string' || !definition[field].trim() || definition[field].length > 8192) {
      throw new Error(`Invalid detection challenge '${definition.id}': ${field} is required (max 8192 chars)`);
    }
  }
  if (!['Easy', 'Medium', 'Hard'].includes(definition.difficulty)) {
    throw new Error(`Invalid detection challenge '${definition.id}': difficulty must be Easy, Medium, or Hard`);
  }
  if (definition.synthetic !== true) {
    throw new Error(`Invalid detection challenge '${definition.id}': synthetic must be true`);
  }
  if (!isPlainObject(definition.thresholds)) {
    throw new Error(`Invalid detection challenge '${definition.id}': thresholds are required`);
  }
  for (const metric of ['precision', 'recall']) {
    const value = definition.thresholds[metric];
    if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0 || value > 1) {
      throw new Error(`Invalid detection challenge '${definition.id}': thresholds.${metric} must be in (0, 1]`);
    }
  }
  if (definition.ruleSkeleton !== undefined &&
      (typeof definition.ruleSkeleton !== 'string' || Buffer.byteLength(definition.ruleSkeleton, 'utf8') > DETECTION_RULE_MAX_BYTES)) {
    throw new Error(`Invalid detection challenge '${definition.id}': ruleSkeleton must be a string within the rule size limit`);
  }
  validateEventSet(definition.id, 'trainingEvents', definition.trainingEvents, { min: 2, max: 100 });
  validateEventSet(definition.id, 'heldOutEvents', definition.heldOutEvents, { min: 2, max: 500 });
  return definition;
}

/** Public view: brief + labelled training events; held-out data stripped. */
export function publicDetectionMetadata(definition) {
  const valid = validateDetectionChallenge(definition);
  return {
    id: valid.id,
    challengeId: detectionChallengeId(valid.id),
    kind: 'detection',
    category: 'detection',
    title: valid.title,
    name: valid.title,
    difficulty: valid.difficulty,
    description: valid.description,
    brief: valid.brief,
    synthetic: true,
    points: DETECTION_POINTS,
    thresholds: cloneJson(valid.thresholds),
    trainingEvents: cloneJson(valid.trainingEvents),
    ruleSkeleton: valid.ruleSkeleton || ''
  };
}

export async function loadDetectionChallenge(detectionId, { detectionsDir } = {}) {
  validateDetectionId(detectionId);
  const base = detectionsDir ? path.resolve(detectionsDir) : getDetectionsDataDir();
  const file = resolvePathInside(
    base,
    sanitizePathComponent(detectionId),
    DETECTION_CHALLENGE_FILENAME
  );
  let raw;
  try {
    raw = await fsPromises.readFile(file, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Detection challenge '${detectionId}' not found`);
    }
    throw err;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Invalid detection challenge '${detectionId}': not valid JSON`);
  }
  const valid = validateDetectionChallenge(parsed);
  if (valid.id !== detectionId) {
    throw new Error(`Invalid detection challenge '${detectionId}': definition id '${valid.id}' does not match its directory`);
  }
  return valid;
}

/**
 * List loadable detection challenges as public metadata. Corrupt entries
 * are skipped with a warning (one broken challenge must not hide the
 * rest); explicit loads still fail closed.
 */
export async function listDetectionChallenges({ detectionsDir } = {}) {
  const base = detectionsDir ? path.resolve(detectionsDir) : getDetectionsDataDir();
  let entries;
  try {
    entries = await fsPromises.readdir(base, { withFileTypes: true });
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }
  const challenges = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    try {
      challenges.push(publicDetectionMetadata(
        await loadDetectionChallenge(entry.name, { detectionsDir: base })
      ));
    } catch (err) {
      logger.warn('DETECTION:LOAD', `Skipping detection challenge '${entry.name}': ${err.message}`);
    }
  }
  challenges.sort((a, b) => a.id.localeCompare(b.id));
  return challenges;
}

function assertYamlShape(value, depth = 0, state = { nodes: 0 }) {
  state.nodes += 1;
  if (state.nodes > 500) invalidRule('Rule is too complex (max 500 YAML nodes)');
  if (depth > DETECTION_RULE_MAX_DEPTH) {
    invalidRule(`Rule is nested too deeply (max depth ${DETECTION_RULE_MAX_DEPTH})`);
  }
  if (Array.isArray(value)) {
    if (value.length > 100) invalidRule('Rule contains an array with more than 100 entries');
    for (const item of value) assertYamlShape(item, depth + 1, state);
    return;
  }
  if (value && typeof value === 'object') {
    if (!isPlainObject(value)) invalidRule('Rule contains a non-plain YAML value');
    const entries = Object.entries(value);
    if (entries.length > 100) invalidRule('Rule contains a mapping with more than 100 entries');
    for (const [key, item] of entries) {
      if (key.length > 256) invalidRule('Rule contains an over-long mapping key');
      assertYamlShape(item, depth + 1, state);
    }
    return;
  }
  if (typeof value === 'string' && value.length > 4096) {
    invalidRule('Rule contains an over-long string value');
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    invalidRule('Rule contains a non-finite number');
  }
  if (!['string', 'number', 'boolean'].includes(typeof value) && value !== null) {
    invalidRule('Rule contains an unsupported YAML value');
  }
}

function rejectYamlAliasesAndTags(ruleText) {
  // js-yaml's load is already a safe loader (no arbitrary JS objects), but
  // anchors/aliases can expand a small submission into a much larger object
  // graph. This challenge subset has no need for them, merge keys, or
  // custom tags, so reject those constructs before parsing.
  if (/^\s*<<\s*:/m.test(ruleText)) {
    invalidRule('YAML merge keys (<<) are not supported in detection rules');
  }
  if (/(^|[\s:\[{,])&[A-Za-z0-9_-]+/m.test(ruleText) ||
      /(^|[\s:\[{,])\*[A-Za-z0-9_-]+/m.test(ruleText)) {
    invalidRule('YAML anchors and aliases are not supported in detection rules; quote wildcard values such as "*.example"');
  }
  if (/(^|[\s:\[{,])![A-Za-z][A-Za-z0-9_-]*/m.test(ruleText)) {
    invalidRule('YAML custom tags are not supported in detection rules');
  }
}

function validateScalarRuleValue(value, context) {
  if (!['string', 'number', 'boolean'].includes(typeof value)) {
    invalidRule(`${context} must be a string, number, or boolean`);
  }
  if (typeof value === 'string' && (!value || value.length > 512)) {
    invalidRule(`${context} must be a non-empty string of at most 512 characters`);
  }
  if (typeof value === 'number' && !Number.isFinite(value)) {
    invalidRule(`${context} must be a finite number`);
  }
  return value;
}

function compileSelection(name, selection) {
  if (!isPlainObject(selection)) {
    invalidRule(`detection.${name} must be a field:value mapping`);
  }
  const entries = Object.entries(selection);
  if (entries.length === 0 || entries.length > 16) {
    invalidRule(`detection.${name} must contain 1-16 field conditions`);
  }
  return entries.map(([rawField, rawValue]) => {
    const [field, ...modifiers] = rawField.split('|');
    if (!FIELD_NAME_PATTERN.test(field)) {
      invalidRule(`detection.${name} has invalid field '${field}'`);
    }
    if (modifiers.length > 1) {
      invalidRule(`detection.${name}.${rawField} uses multiple modifiers; use at most one of |contains, |startswith, or |endswith`);
    }
    const modifier = modifiers[0] || null;
    if (modifier && !SUPPORTED_MODIFIERS.has(modifier)) {
      invalidRule(`Unsupported modifier '|${modifier}' on detection.${name}.${field}; supported modifiers are |contains, |startswith, and |endswith`);
    }
    const values = Array.isArray(rawValue) ? rawValue : [rawValue];
    if (values.length === 0 || values.length > 32) {
      invalidRule(`detection.${name}.${rawField} must contain 1-32 values`);
    }
    return {
      field,
      modifier,
      values: values.map((value, index) => validateScalarRuleValue(
        value,
        `detection.${name}.${rawField}${Array.isArray(rawValue) ? `[${index}]` : ''}`
      ))
    };
  });
}

function compileCondition(condition, selectionNames) {
  if (typeof condition !== 'string' || !condition.trim() || condition.length > 256) {
    invalidRule('detection.condition must be a non-empty string of at most 256 characters');
  }
  const text = condition.trim().replace(/\s+/g, ' ');
  const defined = new Set(selectionNames);
  const expandPattern = (pattern) => {
    if (pattern.endsWith('_*')) {
      const prefix = pattern.slice(0, -1); // keep trailing underscore
      return selectionNames.filter((name) => name.startsWith(prefix));
    }
    return defined.has(pattern) ? [pattern] : [];
  };

  const parsePositive = (part) => {
    let match = part.match(/^(all|any|1) of ([A-Za-z][A-Za-z0-9_]*(?:_\*)?)$/i);
    if (match) {
      const names = expandPattern(match[2]);
      if (names.length === 0) {
        invalidRule(`detection.condition references no defined selections: '${part}'`);
      }
      return { mode: match[1].toLowerCase() === 'all' ? 'all' : 'any', names };
    }
    match = part.match(/^([A-Za-z][A-Za-z0-9_]*)$/);
    if (match && defined.has(match[1])) {
      return { mode: 'all', names: [match[1]] };
    }
    invalidRule(
      `Unsupported detection.condition '${condition}'. Supported forms: ` +
      `'selection', 'all of selection_*', 'any of selection_*', optionally ` +
      `followed by 'and not filter' or 'and not filter_*'`
    );
  };

  const notParts = text.split(/ and not /i);
  if (notParts.length > 2) {
    invalidRule(`Unsupported detection.condition '${condition}': use at most one 'and not' filter clause`);
  }
  const positive = parsePositive(notParts[0]);
  let negativeNames = [];
  if (notParts.length === 2) {
    const filterPart = notParts[1];
    if (!/^[A-Za-z][A-Za-z0-9_]*(?:_\*)?$/.test(filterPart)) {
      invalidRule(`Unsupported filter in detection.condition: '${filterPart}'`);
    }
    negativeNames = expandPattern(filterPart);
    if (negativeNames.length === 0) {
      invalidRule(`detection.condition filter references no defined selections: '${filterPart}'`);
    }
  }
  return { ...positive, negativeNames };
}

/**
 * Parse and validate the supported Sigma subset. Unknown modifiers,
 * conditions, top-level keys, and YAML alias/tag constructs are rejected
 * with a player-actionable error rather than silently ignored.
 */
export function parseDetectionRule(ruleText) {
  if (typeof ruleText !== 'string' || !ruleText.trim()) {
    invalidRule('A Sigma YAML rule is required');
  }
  if (Buffer.byteLength(ruleText, 'utf8') > DETECTION_RULE_MAX_BYTES) {
    invalidRule(`Rule exceeds the ${DETECTION_RULE_MAX_BYTES}-byte limit`);
  }
  rejectYamlAliasesAndTags(ruleText);

  let parsed;
  try {
    parsed = yamlLoad(ruleText);
  } catch (err) {
    invalidRule(`Invalid YAML rule: ${err.message}`);
  }
  assertYamlShape(parsed);
  if (!isPlainObject(parsed)) invalidRule('Rule must be a YAML mapping');

  for (const key of Object.keys(parsed)) {
    if (!SUPPORTED_TOP_LEVEL_KEYS.has(key)) {
      invalidRule(`Unsupported top-level rule key '${key}'`);
    }
  }
  if (typeof parsed.title !== 'string' || !parsed.title.trim() || parsed.title.length > 256) {
    invalidRule('Rule title is required (max 256 characters)');
  }
  if (!isPlainObject(parsed.logsource) || Object.keys(parsed.logsource).length === 0) {
    invalidRule('Rule logsource is required');
  }
  const logsource = {};
  for (const [key, value] of Object.entries(parsed.logsource)) {
    if (!SUPPORTED_LOGSOURCE_KEYS.has(key)) {
      invalidRule(`Unsupported logsource key '${key}'; use product, service, and/or category`);
    }
    if (typeof value !== 'string' || !value.trim() || value.length > 128) {
      invalidRule(`logsource.${key} must be a non-empty string of at most 128 characters`);
    }
    logsource[key] = value.trim();
  }

  if (!isPlainObject(parsed.detection)) {
    invalidRule('Rule detection section is required');
  }
  const selectionEntries = Object.entries(parsed.detection)
    .filter(([name]) => name !== 'condition');
  if (selectionEntries.length === 0 || selectionEntries.length > 16) {
    invalidRule('Rule detection must define 1-16 selections plus a condition');
  }
  const selections = {};
  for (const [name, selection] of selectionEntries) {
    if (!SELECTION_NAME_PATTERN.test(name)) {
      invalidRule(`Invalid selection name '${name}'`);
    }
    selections[name] = compileSelection(name, selection);
  }
  if (!Object.prototype.hasOwnProperty.call(parsed.detection, 'condition')) {
    invalidRule('detection.condition is required');
  }
  const condition = compileCondition(parsed.detection.condition, Object.keys(selections));

  return {
    title: parsed.title.trim(),
    logsource,
    selections,
    condition
  };
}

function eventValue(event, field) {
  if (!isPlainObject(event)) return undefined;
  if (Object.prototype.hasOwnProperty.call(event, field)) return event[field];

  const lowerField = field.toLowerCase();
  for (const [key, value] of Object.entries(event)) {
    if (key.toLowerCase() === lowerField) return value;
  }

  // Reuse sigma.js field mappings so a rule can use Sigma names such as
  // destination.ip / source.ip / destination.port against the canonical
  // event fields used elsewhere in Vigilante (dest_ip / source_ip /
  // dest_port). Also accept an event carrying an alias for the canonical
  // field the rule named directly.
  const canonical = SIGMA_FIELD_MAPPINGS[lowerField];
  if (canonical) {
    if (Object.prototype.hasOwnProperty.call(event, canonical)) return event[canonical];
    for (const [alias, mapped] of Object.entries(SIGMA_FIELD_MAPPINGS)) {
      if (mapped !== canonical) continue;
      for (const [key, value] of Object.entries(event)) {
        if (key.toLowerCase() === alias) return value;
      }
    }
  }
  return undefined;
}

function wildcardMatch(pattern, value) {
  const escaped = pattern
    .split('*')
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

function valueMatches(expected, actual, modifier) {
  if (actual === undefined || actual === null) return false;
  if (typeof expected === 'boolean' || typeof actual === 'boolean') {
    return expected === actual && !modifier;
  }
  if (typeof expected === 'number' || typeof actual === 'number') {
    if (modifier) return false;
    const expectedNumber = Number(expected);
    const actualNumber = Number(actual);
    return Number.isFinite(expectedNumber) && Number.isFinite(actualNumber) &&
      expectedNumber === actualNumber;
  }
  const expectedText = String(expected);
  const actualText = String(actual);
  if (modifier === 'contains') return wildcardMatch(`*${expectedText}*`, actualText);
  if (modifier === 'startswith') return wildcardMatch(`${expectedText}*`, actualText);
  if (modifier === 'endswith') return wildcardMatch(`*${expectedText}`, actualText);
  return wildcardMatch(expectedText, actualText);
}

function selectionMatches(conditions, event) {
  return conditions.every(({ field, modifier, values }) => {
    const actual = eventValue(event, field);
    return values.some((expected) => valueMatches(expected, actual, modifier));
  });
}

/** Evaluate a parsed rule (or rule text) against one flat event object. */
export function evaluateDetectionRule(rule, event) {
  const parsed = typeof rule === 'string' ? parseDetectionRule(rule) : rule;
  if (!parsed || !isPlainObject(parsed.selections) || !parsed.condition) {
    invalidRule('evaluateDetectionRule requires rule text or a parsed detection rule');
  }
  for (const [key, expected] of Object.entries(parsed.logsource || {})) {
    const actual = eventValue(event, key);
    if (typeof actual !== 'string' || actual.toLowerCase() !== expected.toLowerCase()) {
      return false;
    }
  }
  const positiveResults = parsed.condition.names.map((name) =>
    selectionMatches(parsed.selections[name], event)
  );
  const positive = parsed.condition.mode === 'all'
    ? positiveResults.every(Boolean)
    : positiveResults.some(Boolean);
  if (!positive) return false;
  return !(parsed.condition.negativeNames || []).some((name) =>
    selectionMatches(parsed.selections[name], event)
  );
}

/**
 * Grade a rule against the held-out set. The return value deliberately
 * contains aggregate counts/metrics and thresholds only — no held-out
 * event, field value, or per-event outcome can leak through feedback.
 */
export function gradeDetectionRule(ruleText, definition) {
  const valid = validateDetectionChallenge(definition);
  const rule = parseDetectionRule(ruleText);
  let truePositives = 0;
  let falsePositives = 0;
  let falseNegatives = 0;
  let trueNegatives = 0;

  for (const { label, event } of valid.heldOutEvents) {
    const matched = evaluateDetectionRule(rule, event);
    if (label === 'malicious' && matched) truePositives += 1;
    else if (label === 'malicious') falseNegatives += 1;
    else if (matched) falsePositives += 1;
    else trueNegatives += 1;
  }

  const precision = truePositives + falsePositives === 0
    ? 0
    : truePositives / (truePositives + falsePositives);
  const recall = truePositives + falseNegatives === 0
    ? 0
    : truePositives / (truePositives + falseNegatives);

  return {
    solved: precision >= valid.thresholds.precision && recall >= valid.thresholds.recall,
    truePositives,
    falsePositives,
    falseNegatives,
    trueNegatives,
    precision,
    recall,
    thresholds: cloneJson(valid.thresholds)
  };
}
