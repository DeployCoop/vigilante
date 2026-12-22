// FG-5/FG-18 meta-test: every tests/test-*.js suite must be wired into
// the root package.json `test` chain (the chain CI runs via `pnpm test`).
// Four suites were orphaned (test-artex-hardening, test-enhancements-
// routes, test-authz-ldap, test-vigil-sync; the last two ran only via
// `test:ldap`, which no workflow invoked), so CI green did not cover
// them. This suite runs first in the chain and fails fast, naming any
// suite that exists on disk but is not wired, any wired file that does
// not exist, and any duplicate wiring.
//
// To add a suite: add it to the `test` chain. The allowlist below is
// only for a suite that must NOT run in CI, and every entry needs a
// reason; an allowlisted suite that gets wired (or deleted) fails here
// so the list cannot go stale.
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// { file: 'tests/test-....js', reason: 'why it must not run in CI' }
const ALLOWLIST = [];

const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const chain = pkg.scripts?.test || '';
assert.ok(chain, 'package.json must define scripts.test');

// Suites wired in the chain CI actually runs. `test:ldap` or any other
// script does not count: no workflow invokes it (FG-5).
const wired = [...chain.matchAll(/(?:^|&&)\s*node\s+(?:--test\s+)?(\S+\.js)/g)]
  .map((m) => m[1]);

const onDisk = fs.readdirSync(path.join(root, 'tests'))
  .filter((f) => /^test-.*\.js$/.test(f))
  .map((f) => `tests/${f}`)
  .sort();

const allowlisted = new Map(ALLOWLIST.map((e) => [e.file, e.reason]));
for (const [file, reason] of allowlisted) {
  assert.ok(reason && reason.trim(), `allowlist entry ${file} needs a reason`);
  assert.ok(onDisk.includes(file), `allowlisted ${file} no longer exists; remove the entry`);
  assert.ok(!wired.includes(file), `allowlisted ${file} is wired in the chain; remove the entry`);
}

const unwired = onDisk.filter((f) => !wired.includes(f) && !allowlisted.has(f));
assert.deepStrictEqual(
  unwired, [],
  `test suites on disk but not wired into package.json "test" chain (FG-5): ${unwired.join(', ')}`
);

const missing = wired.filter((f) => !fs.existsSync(path.join(root, f)));
assert.deepStrictEqual(missing, [], `wired test files do not exist: ${missing.join(', ')}`);

const duplicates = wired.filter((f, i) => wired.indexOf(f) !== i);
assert.deepStrictEqual(duplicates, [], `test files wired more than once: ${duplicates.join(', ')}`);

// The one non-tests/ suite in the chain must stay wired.
assert.ok(
  wired.includes('packages/vigilante_lib/test/authz.test.js'),
  'packages/vigilante_lib/test/authz.test.js must stay in the test chain'
);

console.log(
  `✔ ci wiring (FG-5): ${onDisk.length} tests/test-*.js suites, ` +
  `${wired.length} chain entries, ${allowlisted.size} allowlisted, 0 unwired`
);
