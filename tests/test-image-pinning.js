// R44 (#74) / FG-6 / FG-15: container images must be pinned to an exact
// tag or a digest, everywhere they are named -- JS constants, chart
// values.yaml, override values, manifests and templates. The previous
// version of this suite imported ten JS constants only, so YAML floats
// (Greenbone :stable, flamingo chart :latest, empty vigil tags) and JS
// constants it did not import (Dex, k3d node) passed unseen.
//
// Known-unpinned images are enumerated once, in KNOWN_EXCEPTIONS below,
// and asserted as exceptions -- not passes. Each entry must still be
// present in the scan (a stale entry fails, so pinning an image forces
// removing its entry), and any non-exact ref not in the list fails.
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TRIVY_IMAGE } from '../packages/vigilante_lib/src/engine/trivy.js';
import { NAABU_IMAGE, HTTPX_IMAGE } from '../packages/vigilante_lib/src/engine/recon.js';
import { NETEXEC_IMAGE, NETEXEC_IMAGE_PINNED } from '../packages/vigilante_lib/src/engine/netexec.js';
import { NUCLEI_IMAGE } from '../packages/vigilante_lib/src/engine/nuclei.js';
import { KUBE_BENCH_IMAGE, KUBE_HUNTER_IMAGE } from '../packages/vigilante_lib/src/engine/kubeaudit.js';
import { BUSYBOX_IMAGE, NGINX_IMAGE, CHALLENGE_TEMPLATES } from '../packages/vigilante_lib/src/engine/kctf.js';
import { DEFAULT_DEX_IMAGE, DEFAULT_SYNC_CRON_IMAGE } from '../packages/vigilante_lib/src/engine/vigil-sync.js';
import { K3D_NODE_IMAGE } from '../packages/vigilante_lib/src/engine/cluster.js';
import { ARTEX_IMAGE, ARTEX_IMAGE_PINNED } from '../packages/vigilante_lib/src/modules/artex/index.js';
import { FLAMINGO_IMAGE, FLAMINGO_IMAGE_PINNED } from '../packages/vigilante_lib/src/modules/flamingo/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = 'packages/vigilante_lib/src';

// Exact = digest, or an anchored x.y.z tag (optional v prefix, suffix
// such as -alpine/-dind/-k3s1 allowed), or a dated RELEASE tag
// (pgsty/silo). Minor-floats (rabbitmq:4.3-management, busybox:1.36),
// :latest/:stable/:alpine and empty tags are NOT exact.
const EXACT_TAG = /^v?\d+\.\d+\.\d+(?:[-.+][0-9A-Za-z][0-9A-Za-z.-]*)?$/;
const RELEASE_TAG = /^RELEASE\.\d{4}-\d{2}-\d{2}T[0-9A-Za-z.-]+$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

function isExactRef(ref) {
  if (!ref) return false;
  const at = ref.lastIndexOf('@');
  if (at !== -1) return DIGEST.test(ref.slice(at + 1));
  const slash = ref.lastIndexOf('/');
  const colon = ref.lastIndexOf(':');
  if (colon <= slash) return false; // untagged (= :latest)
  const tag = ref.slice(colon + 1);
  return EXACT_TAG.test(tag) || RELEASE_TAG.test(tag);
}

// Single allowlist of known exceptions (#74 / FG-15). `ref` is matched
// exactly; `fileIncludes` narrows an entry to one file (used for the
// empty first-party vigil tags, whose ref is empty by design).
const KNOWN_EXCEPTIONS = [
  { ref: 'ghcr.io/pennyw0rth/netexec:latest', reason: 'TODO(#74): no verifiable version tag upstream yet' },
  { ref: 'ghcr.io/joshuacox/flamingo:latest', reason: 'TODO(#74): no verifiable version tag upstream yet (JS constant + chart values + override values)' },
  { ref: 'registry.community.greenbone.net/community/pg-gvm:stable', reason: 'TODO(#74): Greenbone publishes :stable; no exact tag verified (chart values + override values)' },
  { ref: 'registry.community.greenbone.net/community/ospd-openvas:stable', reason: 'TODO(#74): Greenbone publishes :stable; no exact tag verified (chart values + override values)' },
  { ref: 'registry.community.greenbone.net/community/notus-data', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/scap-data', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/cert-bund-data', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/dfn-cert-data', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/data-objects', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/report-formats', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/gpg-data', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/vulnerability-tests', reason: 'TODO(#74): Greenbone data image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/openvas-scanner:stable', reason: 'TODO(#74): Greenbone publishes :stable; no exact tag verified (deployment template literals)' },
  { ref: 'registry.community.greenbone.net/community/redis-server', reason: 'TODO(#74): Greenbone redis image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'registry.community.greenbone.net/community/gvmd:stable', reason: 'TODO(#74): Greenbone publishes :stable; no exact tag verified (deployment template literals)' },
  { ref: 'registry.community.greenbone.net/community/gsa:stable', reason: 'TODO(#74): Greenbone publishes :stable; no exact tag verified (deployment template literals)' },
  { ref: 'registry.community.greenbone.net/community/gvm-tools', reason: 'TODO(#74): Greenbone tools image, untagged in deployment template (implicit :latest); no exact tag verified, do not guess' },
  { ref: 'rabbitmq:4.3-management', reason: 'FG-15: minor-float in opencti chart values; exact 4.3.x-management tag not verified, do not guess' },
  { ref: 'postgres:16.16-alpine', reason: 'FG-15: two-component upstream versioning (Postgres 16.16 is the exact patch release); tag is mutable, digest pin still TODO(#74)' },
  { ref: 'busybox:1.36', reason: 'FG-15: minor-float hardcoded in redairange template; align with BUSYBOX_IMAGE in engine/kctf.js and remove this entry' },
  { ref: 'erdemozgen/redairange:1', reason: 'FG-6: major-float literal in engine/redairange.js scenario catalog (x7); chart values pin 1.2.0 -- align the literals and remove this entry' },
  { ref: 'python:3.11-slim', reason: 'FG-6: minor-float literal in engine/redairange.js compose generation; exact 3.11.x-slim tag not verified, do not guess' },
  { ref: '', fileIncludes: 'modules/vigil-soc/charts/vigil/values.yaml', reason: 'FG-15: first-party vigil backend/daemon/workers/agent images, empty repository+tag fall back to .Chart.AppVersion; template must fail on empty tag instead' },
];

const refs = []; // { ref, where }
const addRef = (ref, where) => refs.push({ ref: String(ref ?? '').trim(), where });

// 1. Imported JS constants (kept from the original suite, plus Dex and
//    the k3d node image, which it missed).
const pinned = {
  TRIVY_IMAGE, NAABU_IMAGE, HTTPX_IMAGE, NUCLEI_IMAGE,
  KUBE_BENCH_IMAGE, KUBE_HUNTER_IMAGE, BUSYBOX_IMAGE, NGINX_IMAGE,
  DEFAULT_DEX_IMAGE, DEFAULT_SYNC_CRON_IMAGE, K3D_NODE_IMAGE, ARTEX_IMAGE
};
for (const [name, ref] of Object.entries(pinned)) addRef(ref, `JS constant ${name}`);
addRef(NETEXEC_IMAGE, 'JS constant NETEXEC_IMAGE');
addRef(FLAMINGO_IMAGE, 'JS constant FLAMINGO_IMAGE');
assert.strictEqual(ARTEX_IMAGE_PINNED, true);
// Known-unpinned exceptions (#74): flags must stay false until pinned.
assert.strictEqual(NETEXEC_IMAGE_PINNED, false);
assert.strictEqual(FLAMINGO_IMAGE_PINNED, false);

// Every built-in kCTF template image is pinned.
for (const tpl of CHALLENGE_TEMPLATES) {
  if (tpl.image) addRef(tpl.image, `kCTF template ${tpl.id}`);
}

// 2. Text scan for JS image constants the imports above might miss in
//    future: export const SOMETHING_IMAGE = '...'; anywhere under src/.
function walk(dir, exts, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, exts, out);
    else if (exts.some((e) => entry.name.endsWith(e))) out.push(full);
  }
  return out;
}
const rel = (full) => path.relative(root, full).split(path.sep).join('/');

for (const file of walk(path.join(root, SRC), ['.js'])) {
  const text = fs.readFileSync(file, 'utf8');
  for (const m of text.matchAll(/export\s+const\s+([A-Z0-9_]*IMAGE[A-Z0-9_]*)\s*=\s*'([^']+)'/g)) {
    if (!Object.values(pinned).includes(m[2]) && m[2] !== NETEXEC_IMAGE && m[2] !== FLAMINGO_IMAGE) {
      addRef(m[2], `JS constant ${m[1]} in ${rel(file)}`);
    }
  }
  // Literal image refs in JS catalogs/compose generation (FG-6: e.g.
  // redairange scenario images, which no constant names).
  for (const m of text.matchAll(/\bimage:\s*'([A-Za-z0-9][A-Za-z0-9._/-]*:[A-Za-z0-9][A-Za-z0-9._-]*)'/g)) {
    addRef(m[1], `JS image literal in ${rel(file)}`);
  }
}

// 3. YAML scan: chart values, override values, manifests, templates.
//    Line-based on purpose -- Helm templates are not valid YAML.
//    Extracts (a) repository/tag/digest under an `image:` block and
//    (b) literal `image: <ref>` lines. Templated image lines
//    ({{ .Values... }}) are covered through their values; a template
//    that defaults an empty tag to .Chart.AppVersion is recorded so
//    the fallback cannot spread silently.
const appVersionFallbacks = [];
function scanYaml(file) {
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  let block = null; // { indent, repository, tag, digest, line }
  const flush = () => {
    if (!block) return;
    const where = `${rel(file)}:${block.line}`;
    if (block.digest) addRef(`${block.repository}@${block.digest}`, where);
    else if (block.repository !== undefined || block.tag !== undefined) {
      addRef(block.repository && block.tag ? `${block.repository}:${block.tag}` : '', where);
    }
    block = null;
  };
  const scalar = (raw) => raw.replace(/\s+#.*$/, '').trim().replace(/^["']|["']$/g, '');
  lines.forEach((line, i) => {
    if (/^\s*#/.test(line) || !line.trim()) return;
    const indent = line.length - line.trimStart().length;
    const imageBlock = line.match(/^(\s*)image:\s*(?:#.*)?$/);
    const imageLiteral = line.match(/^\s*-?\s*image:\s+(\S.*?)\s*$/);
    if (block && indent <= block.indent) flush();
    if (imageBlock) {
      flush();
      block = { indent, line: i + 1 };
      return;
    }
    if (block && indent > block.indent) {
      const kv = line.match(/^\s*(repository|tag|digest):\s*(.*?)\s*$/);
      if (kv) block[kv[1]] = scalar(kv[2]);
      return;
    }
    if (imageLiteral) {
      const value = scalar(imageLiteral[1]);
      if (value.includes('{{')) {
        if (/default\s+\.Chart\.AppVersion/.test(value)) {
          appVersionFallbacks.push(`${rel(file)}:${i + 1}`);
        }
      } else {
        addRef(value, `${rel(file)}:${i + 1}`);
      }
    }
  });
  flush();
}
for (const file of walk(path.join(root, SRC), ['.yaml', '.yml'])) scanYaml(file);

// Classify every ref: exact, known exception, or failure.
const exceptionHits = KNOWN_EXCEPTIONS.map(() => 0);
const failures = [];
let exactCount = 0;
for (const { ref, where } of refs) {
  if (isExactRef(ref)) { exactCount += 1; continue; }
  const idx = KNOWN_EXCEPTIONS.findIndex(
    (e) => e.ref === ref && (!e.fileIncludes || where.includes(e.fileIncludes))
  );
  if (idx === -1) failures.push(`${where}: image is not exact-tag/digest pinned: ${ref || '(empty repository/tag)'}`);
  else exceptionHits[idx] += 1;
}
assert.deepStrictEqual(
  failures, [],
  `unpinned images not in KNOWN_EXCEPTIONS (FG-6):\n${failures.join('\n')}`
);
KNOWN_EXCEPTIONS.forEach((entry, i) => {
  assert.ok(
    exceptionHits[i] > 0,
    `stale KNOWN_EXCEPTIONS entry, no longer present in scan -- remove it: ${entry.ref || '(empty)'} (${entry.reason})`
  );
});

console.log(
  `✔ image pinning (R44/#74, FG-6): ${refs.length} refs scanned, ${exactCount} exact, ` +
  `${exceptionHits.reduce((a, b) => a + b, 0)} known-exception refs in ${KNOWN_EXCEPTIONS.length} entries, ` +
  `${appVersionFallbacks.length} AppVersion template fallbacks (${appVersionFallbacks.join(', ') || 'none'})`
);
