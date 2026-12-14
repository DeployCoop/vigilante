/**
 * High-Throughput Embedded Security Data Lake Engine
 * In-process, zero-dependency SQL analytics over security telemetry
 * (Falco alerts, Zeek conn/dns logs, Suricata eve, K8s audit, and CTI hits).
 * Supports retrospective threat hunting against newly ingested IOCs.
 */

import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { getVigilanteDatalakeDir } from './config.js';
import { logger } from '../utils/logger.js';

const require = createRequire(import.meta.url);

let DatabaseSync = null;
try {
  const sqlite = require('node:sqlite');
  DatabaseSync = sqlite.DatabaseSync || null;
} catch {
  try {
    DatabaseSync = require('better-sqlite3');
  } catch {
    DatabaseSync = null;
  }
}

let dbInstance = null;
let activeBackend = 'sqlite';
// Path of the database file the writer handle opened (set by initDataLake);
// the read-only query handle below opens the same file separately.
let dbPathUsed = null;
let readOnlyDbInstance = null;

/**
 * Attempt to load the official DuckDB driver if installed
 * @returns {Object|null}
 */
function tryLoadDuckDb() {
  try {
    return require('duckdb');
  } catch {
    try {
      return require('@duckdb/node-api');
    } catch {
      return null;
    }
  }
}

/**
 * Returns the currently active Data Lake SQL engine backend ('sqlite' or 'duckdb')
 * @returns {'sqlite'|'duckdb'}
 */
export function getDataLakeBackend() {
  return activeBackend;
}

/**
 * Get or initialize embedded Data Lake database instance.
 * Defaults to built-in zero-dependency SQLite (free first),
 * with support for official DuckDB when requested/installed.
 * @param {string|Object} [customPathOrOptions='']
 * @param {Object} [options={}]
 * @returns {DatabaseSync|Object}
 */
export function initDataLake(customPathOrOptions = '', options = {}) {
  let opts = options;
  let dbPath = customPathOrOptions;

  if (typeof customPathOrOptions === 'object' && customPathOrOptions !== null) {
    opts = customPathOrOptions;
    dbPath = opts.customPath || opts.path || '';
  }

  if (dbInstance) return dbInstance;

  const preferredBackend = (opts.backend || process.env.VIGILANTE_DATALAKE_BACKEND || 'auto').toLowerCase();
  const duckdbPkg = (preferredBackend === 'duckdb' || preferredBackend === 'official') ? tryLoadDuckDb() : null;

  if ((preferredBackend === 'duckdb' || preferredBackend === 'official') && !duckdbPkg) {
    logger.warn(
      'DATALAKE',
      "Official DuckDB backend requested ('duckdb'), but 'duckdb' package is not installed. Falling back to built-in zero-dependency high-throughput SQLite engine."
    );
  }

  if (!dbPath) {
    const lakeDir = getVigilanteDatalakeDir();
    if (!fsSync.existsSync(lakeDir)) {
      fsSync.mkdirSync(lakeDir, { recursive: true });
    }
    const ext = (duckdbPkg && (preferredBackend === 'duckdb' || preferredBackend === 'official')) ? 'duckdb' : 'db';
    dbPath = path.join(lakeDir, `events.${ext}`);
  }

  dbPathUsed = dbPath;

  // Official DuckDB Adapter (when installed and requested)
  if (duckdbPkg && (preferredBackend === 'duckdb' || preferredBackend === 'official')) {
    activeBackend = 'duckdb';
    const ddb = new duckdbPkg.Database(dbPath);
    ddb.run(`
      CREATE TABLE IF NOT EXISTS security_events (
        id VARCHAR PRIMARY KEY,
        event_type VARCHAR NOT NULL,
        source_pod VARCHAR,
        source_ip VARCHAR,
        dest_ip VARCHAR,
        dest_port INTEGER,
        severity VARCHAR NOT NULL,
        mitre_technique VARCHAR,
        indicator VARCHAR,
        raw_json VARCHAR,
        timestamp VARCHAR NOT NULL
      );
    `);
    logger.info('DATALAKE', `Initialized Official DuckDB Security Data Lake at ${dbPath}`);
    dbInstance = {
      backend: 'duckdb',
      rawDb: ddb,
      exec: (sql) => ddb.exec(sql),
      close: () => ddb.close(),
      prepare: (sql) => ({
        // The legacy duckdb client is callback-based: there is no
        // synchronous query. Return a real Promise — the previous
        // implementation returned the (always empty) local array before
        // the callback could populate it, so every DuckDB-backed query
        // silently matched nothing.
        all: (...params) => new Promise((resolve, reject) => {
          ddb.all(sql, ...params, (err, res) => {
            if (err) reject(err);
            else resolve(res || []);
          });
        }),
        run: (...params) => {
          ddb.run(sql, ...params);
        }
      })
    };
    return dbInstance;
  }

  // Free First: Built-in Node.js SQLite (DatabaseSync)
  activeBackend = 'sqlite';
  if (!DatabaseSync) {
    throw new Error(
      "SQLite engine unavailable: built-in 'node:sqlite' requires Node.js >= 22.5.0, or install 'better-sqlite3' / 'duckdb'."
    );
  }
  const db = new DatabaseSync(dbPath);

  // Initialize unified security events schema
  db.exec(`
    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      event_type TEXT NOT NULL,
      source_pod TEXT,
      source_ip TEXT,
      dest_ip TEXT,
      dest_port INTEGER,
      severity TEXT NOT NULL,
      mitre_technique TEXT,
      indicator TEXT,
      raw_json TEXT,
      timestamp TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_events_src ON security_events(source_ip);
    CREATE INDEX IF NOT EXISTS idx_events_dst ON security_events(dest_ip);
    CREATE INDEX IF NOT EXISTS idx_events_indicator ON security_events(indicator);
    CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);
  `);

  logger.info('DATALAKE', `Initialized Security Data Lake (${activeBackend}) at ${dbPath}`);
  dbInstance = db;
  return db;
}

/**
 * Close Data Lake database instance (useful for clean test teardowns)
 */
export function closeDataLake() {
  if (readOnlyDbInstance) {
    try {
      readOnlyDbInstance.close();
    } catch {
      // Ignore
    }
    readOnlyDbInstance = null;
  }
  if (dbInstance) {
    try {
      dbInstance.close();
    } catch {
      // Ignore
    }
    dbInstance = null;
    activeBackend = 'sqlite';
  }
}

// Statement keywords that must never appear as bare words in a read-only
// query. A single SELECT cannot contain them as statements, but rejecting
// them outright also closes PRAGMA/ATTACH smuggling and multi-statement
// tricks smuggled past a naive leading-keyword check.
const READ_ONLY_FORBIDDEN_KEYWORDS = new Set([
  'insert', 'update', 'delete', 'drop', 'create', 'alter', 'pragma',
  'attach', 'detach', 'vacuum', 'analyze', 'reindex', 'replace',
  'truncate', 'grant', 'revoke', 'call', 'exec', 'execute',
  'savepoint', 'release', 'begin', 'commit', 'rollback', 'transaction',
  // WITH opens data-modifying CTEs (WITH ... INSERT/UPDATE/DELETE) in
  // SQLite, so CTEs are rejected outright: the leading keyword must be
  // a plain SELECT.
  'with'
]);

// Functions that read or write files — or load code — from inside a SELECT.
// SQLite ships readfile()/writefile()/load_extension(); DuckDB adds its
// read_* file readers and glob(). None of them belong in an analytical
// query over the security_events table.
const READ_ONLY_FORBIDDEN_FUNCTIONS = new Set([
  'readfile', 'writefile', 'load_extension',
  'read_csv', 'read_csv_auto', 'read_parquet', 'read_json', 'read_json_auto',
  'read_ndjson', 'read_text', 'read_blob', 'st_read', 'glob',
  'read_file', 'parquet_scan', 'csv_scan', 'json_scan', 'sqlite_scan',
  'postgres_scan', 'mysql_scan', 'iceberg_scan', 'delta_scan'
]);

// R10 residual: arbitrary SELECT over any table (sqlite_master, future
// tables) and DuckDB file-table forms (FROM '<path>') were still open.
// The lake has exactly one table; FROM/JOIN may name only it (or a
// parenthesized subquery, whose own FROM is checked the same way).
const READ_ONLY_ALLOWED_TABLES = new Set(['security_events']);

/**
 * Scan SQL once, tracking quoted strings and comments, and return the bare
 * words found outside strings/comments (with whether each is immediately
 * followed by '(') plus the comment-stripped SQL. Quoted text is never
 * treated as code: a search for the literal 'DROP TABLE' must not trip
 * the validator, and a '--' inside a string must not start a comment.
 * @param {string} sql
 * @returns {{ words: Array<{ word: string, isCall: boolean }>, stripped: string }}
 */
function scanSqlWords(sql) {
  const words = [];
  let stripped = '';
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i];
    // Single-quoted string literal ('' is an escaped quote). The literal
    // is replaced by an empty placeholder in the stripped text, so a ';'
    // inside a searched value (e.g. WHERE x = 'a;b') cannot trip the
    // multi-statement check.
    if (ch === "'") {
      let j = i + 1;
      while (j < n) {
        if (sql[j] === "'") {
          if (sql[j + 1] === "'") { j += 2; continue; }
          break;
        }
        j++;
      }
      stripped += "''";
      i = Math.min(j + 1, n);
      continue;
    }
    // Double-quoted / backtick / bracket-quoted identifier (same
    // placeholder treatment as string literals).
    if (ch === '"' || ch === '`') {
      let j = i + 1;
      while (j < n && sql[j] !== ch) j++;
      stripped += ch + ch;
      i = Math.min(j + 1, n);
      continue;
    }
    if (ch === '[') {
      let j = i + 1;
      while (j < n && sql[j] !== ']') j++;
      stripped += '[]';
      i = Math.min(j + 1, n);
      continue;
    }
    // Line comment -- to end of line.
    if (ch === '-' && sql[i + 1] === '-') {
      let j = i + 2;
      while (j < n && sql[j] !== '\n') j++;
      stripped += ' ';
      i = j;
      continue;
    }
    // Block comment /* ... */ (unterminated is a syntax error: fail closed).
    if (ch === '/' && sql[i + 1] === '*') {
      const end = sql.indexOf('*/', i + 2);
      if (end === -1) {
        throw new Error('Rejected SQL: unterminated block comment');
      }
      stripped += ' ';
      i = end + 2;
      continue;
    }
    // Bare word (identifier or keyword).
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const word = sql.slice(i, j);
      let k = j;
      while (k < n && /\s/.test(sql[k])) k++;
      words.push({ word, isCall: sql[k] === '(' });
      stripped += word;
      i = j;
      continue;
    }
    stripped += ch;
    i++;
  }
  return { words, stripped };
}

/**
 * Reject anything but a single SELECT statement. Leading-keyword allowlist
 * (SELECT only), comments stripped first, at most one trailing semicolon,
 * no statement keywords and no file-reading/file-writing functions anywhere
 * outside string literals. Throws on anything else — fail closed.
 * @param {string} sql
 */
export function validateReadOnlySql(sql) {
  if (typeof sql !== 'string' || !sql.trim()) {
    throw new Error('Rejected SQL: query must be a non-empty string');
  }
  const { words, stripped } = scanSqlWords(sql);
  if (words.length === 0 || words[0].word.toLowerCase() !== 'select') {
    throw new Error('Rejected SQL: only a single SELECT statement is allowed');
  }
  // At most one semicolon, and only as the final character.
  const trimmed = stripped.trim();
  const body = trimmed.endsWith(';') ? trimmed.slice(0, -1) : trimmed;
  if (body.includes(';')) {
    throw new Error('Rejected SQL: multiple statements are not allowed');
  }
  for (const { word, isCall } of words) {
    const lower = word.toLowerCase();
    if (READ_ONLY_FORBIDDEN_KEYWORDS.has(lower)) {
      throw new Error(`Rejected SQL: keyword '${word}' is not allowed in a read-only query`);
    }
    if (isCall && (READ_ONLY_FORBIDDEN_FUNCTIONS.has(lower) || lower.endsWith('_scan') || lower.startsWith('read_'))) {
      throw new Error(`Rejected SQL: function '${word}' is not allowed in a read-only query`);
    }
  }
  // Table allowlist on the comment/string-stripped text: every FROM/JOIN
  // must be followed by security_events or '(' — a quoted file path
  // (FROM '<path>', stripped to FROM '') or any other table is rejected.
  const tableRe = /\b(?:from|join)\s+([^\s,()]+|\()/gi;
  let tm;
  let sawTable = false;
  while ((tm = tableRe.exec(stripped)) !== null) {
    sawTable = true;
    const target = tm[1].replace(/^["`\[]|["`\]]$/g, '').toLowerCase();
    if (target !== '(' && !READ_ONLY_ALLOWED_TABLES.has(target)) {
      throw new Error(`Rejected SQL: table '${tm[1]}' is not allowed in a read-only query (only security_events)`);
    }
  }
  if (/\b(?:from|join)\s+(?:security_events|\([^)]*\))\s*,/i.test(stripped)) {
    throw new Error('Rejected SQL: comma joins are not allowed in a read-only query');
  }
  if (!sawTable) {
    throw new Error('Rejected SQL: query must read from security_events');
  }
}

/**
 * Read-only handle over the same database file, opened as a separate
 * connection with `PRAGMA query_only = ON` so even a validator bypass
 * cannot mutate the lake. The writer handle stays write-capable for
 * ingestion. DuckDB has no equivalent switch in the legacy driver, so
 * that backend relies on the SELECT-only validator (documented).
 * @returns {Object} Database handle with a prepare() method
 */
function getReadOnlyDataLake() {
  const db = initDataLake();
  if (db.backend === 'duckdb') {
    return db;
  }
  if (!readOnlyDbInstance) {
    readOnlyDbInstance = new DatabaseSync(dbPathUsed);
    readOnlyDbInstance.exec('PRAGMA query_only = ON');
  }
  return readOnlyDbInstance;
}

/**
 * Ingest an array of normalized security events into the Data Lake
 * @param {string} eventType e.g. 'falco', 'zeek', 'suricata', 'audit', 'canary'
 * @param {Array<Object>} events List of event objects
 * @returns {number} Count of successfully ingested records
 */
export function ingestSecurityEvents(eventType, events = []) {
  const db = initDataLake();
  if (!events || events.length === 0) return 0;

  const insertStmt = db.prepare(`
    INSERT OR REPLACE INTO security_events (
      id, event_type, source_pod, source_ip, dest_ip, dest_port, severity, mitre_technique, indicator, raw_json, timestamp
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  db.exec('BEGIN TRANSACTION');
  let inserted = 0;

  try {
    for (const ev of events) {
      const id = ev.id || `${eventType}-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
      const srcPod = ev.sourcePod || ev.pod || ev.podName || null;
      const srcIp = ev.sourceIp || ev.srcIp || ev.src || null;
      const dstIp = ev.destIp || ev.dstIp || ev.dst || null;
      const dstPort = ev.destPort || ev.dstPort || ev.port || null;
      const severity = (ev.severity || 'INFO').toUpperCase();
      const mitre = ev.mitreTechnique || ev.technique || null;
      const indicator = ev.indicator || ev.ioc || ev.query || null;
      const rawJson = typeof ev === 'string' ? ev : JSON.stringify(ev);
      const ts = ev.timestamp || new Date().toISOString();

      insertStmt.run(id, eventType, srcPod, srcIp, dstIp, dstPort ? Number(dstPort) : null, severity, mitre, indicator, rawJson, ts);
      inserted++;
    }
    db.exec('COMMIT');
    logger.info('DATALAKE', `Ingested ${inserted} [${eventType}] records into Data Lake.`);
  } catch (err) {
    db.exec('ROLLBACK');
    logger.error('DATALAKE', `Ingestion failed: ${err.message}`);
    throw err;
  }

  return inserted;
}

/**
 * Execute an analytical SQL query across Data Lake events. Read-only by
 * construction: the SQL must pass validateReadOnlySql (single SELECT, no
 * statement keywords, no file-access functions) and runs on a separate
 * connection with `PRAGMA query_only = ON` (SQLite backend). Bound
 * parameters are passed through to the prepared statement unchanged.
 * @param {string} sql
 * @param {Array<any>} [params=[]]
 * @returns {Array<Object>} Row results
 */
export const MAX_DATALAKE_QUERY_ROWS = 1000;

export async function queryDataLake(sql, params = []) {
  validateReadOnlySql(sql);
  const db = getReadOnlyDataLake();
  // R10: bound the result set even when the caller omitted LIMIT.
  const body = sql.trim().replace(/;\s*$/, '');
  const capped = /\blimit\b/i.test(body) ? body : `SELECT * FROM (${body}) LIMIT ${MAX_DATALAKE_QUERY_ROWS}`;
  const stmt = db.prepare(capped);
  // Awaited uniformly: the SQLite backend resolves synchronously, the
  // DuckDB backend returns a Promise.
  return await stmt.all(...params);
}

/**
 * Perform a retrospective threat hunt across historical events matching CTI indicators
 * @param {Array<string|Object>} indicators List of IPs, domains, or hash strings
 * @returns {Array<Object>} Historical matches
 */
export async function runRetrospectiveThreatHunt(indicators = []) {
  const db = initDataLake();
  const matches = [];

  for (const item of indicators) {
    const val = typeof item === 'string' ? item : (item.ip || item.domain || item.hash || '');
    if (!val) continue;

    const query = `
      SELECT id, event_type, source_pod, source_ip, dest_ip, dest_port, severity, mitre_technique, indicator, timestamp
      FROM security_events
      WHERE source_ip = ? OR dest_ip = ? OR indicator LIKE ? ESCAPE '\\' OR raw_json LIKE ? ESCAPE '\\'
      ORDER BY timestamp DESC
      LIMIT 100
    `;

    // The indicator is matched literally: escape LIKE wildcards so an IOC
    // containing % or _ cannot over-match unrelated events.
    const likeVal = `%${String(val).replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_')}%`;
    const rows = await db.prepare(query).all(val, val, likeVal, likeVal);
    if (rows && rows.length > 0) {
      matches.push({
        indicator: val,
        matchCount: rows.length,
        firstSeen: rows[rows.length - 1].timestamp,
        lastSeen: rows[0].timestamp,
        affectedPods: Array.from(new Set(rows.map(r => r.source_pod).filter(Boolean))),
        events: rows
      });
    }
  }

  logger.info('DATALAKE', `Retrospective threat hunt completed: ${matches.length} matched indicators found.`);
  return matches;
}
