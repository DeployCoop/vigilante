// R44 (#74): container images must be pinned to exact release tags, not
// floating refs (:latest, :stable, :alpine, major-only). The two known
// exceptions are asserted explicitly so they cannot silently multiply:
// netexec and flamingo have no verifiable version tag upstream yet.
import assert from 'node:assert';
import { TRIVY_IMAGE } from '../packages/vigilante_lib/src/engine/trivy.js';
import { NAABU_IMAGE, HTTPX_IMAGE } from '../packages/vigilante_lib/src/engine/recon.js';
import { NETEXEC_IMAGE, NETEXEC_IMAGE_PINNED } from '../packages/vigilante_lib/src/engine/netexec.js';
import { NUCLEI_IMAGE } from '../packages/vigilante_lib/src/engine/nuclei.js';
import { KUBE_BENCH_IMAGE, KUBE_HUNTER_IMAGE } from '../packages/vigilante_lib/src/engine/kubeaudit.js';
import { BUSYBOX_IMAGE, NGINX_IMAGE, CHALLENGE_TEMPLATES } from '../packages/vigilante_lib/src/engine/kctf.js';
import { DEFAULT_SYNC_CRON_IMAGE } from '../packages/vigilante_lib/src/engine/vigil-sync.js';
import { ARTEX_IMAGE, ARTEX_IMAGE_PINNED } from '../packages/vigilante_lib/src/modules/artex/index.js';
import { FLAMINGO_IMAGE, FLAMINGO_IMAGE_PINNED } from '../packages/vigilante_lib/src/modules/flamingo/index.js';

const FLOATING = /:(latest|stable|edge|main|master)$|:alpine$/; // versioned -alpine tags (nginx:1.31.11-alpine) are pinned
const EXACT_TAG = /:v?\d+\.\d+\.\d+/; // optional v prefix (naabu:v2.8.0); suffixes like -alpine allowed after the patch version
const pinned = {
  TRIVY_IMAGE, NAABU_IMAGE, HTTPX_IMAGE, NUCLEI_IMAGE,
  KUBE_BENCH_IMAGE, KUBE_HUNTER_IMAGE, BUSYBOX_IMAGE, NGINX_IMAGE,
  DEFAULT_SYNC_CRON_IMAGE, ARTEX_IMAGE
};
for (const [name, ref] of Object.entries(pinned)) {
  assert.ok(!FLOATING.test(ref), `${name} must not float: ${ref}`);
  assert.match(ref, EXACT_TAG, `${name} must carry an exact version tag: ${ref}`);
}
assert.strictEqual(ARTEX_IMAGE_PINNED, true);

// Known-unpinned exceptions (#74): flag must stay false until pinned.
assert.strictEqual(NETEXEC_IMAGE_PINNED, false);
assert.strictEqual(FLAMINGO_IMAGE_PINNED, false);
assert.ok(FLOATING.test(NETEXEC_IMAGE));
assert.ok(FLOATING.test(FLAMINGO_IMAGE));

// Every built-in kCTF template image is pinned.
for (const tpl of CHALLENGE_TEMPLATES) {
  if (tpl.image) {
    assert.ok(!FLOATING.test(tpl.image), `template ${tpl.id} floats: ${tpl.image}`);
    assert.match(tpl.image, EXACT_TAG, `template ${tpl.id} must carry an exact version tag: ${tpl.image}`);
  }
}
console.log('✔ image pinning (R44/#74) assertions passed');
