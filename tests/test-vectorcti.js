import assert from 'node:assert';
import {
  generateLocalEmbedding,
  cosineSimilarity,
  initSemanticThreatCatalog,
  semanticThreatSearch
} from '../src/engine/vectorcti.js';

console.log('🧪 Testing Local Offline Semantic CTI & Vector Threat Search Engine...');

// Test 1: generateLocalEmbedding & cosineSimilarity
const vec1 = generateLocalEmbedding('bash shell reverse execution in container');
const vec2 = generateLocalEmbedding('interactive sh terminal shell spawned in web pod');
const vec3 = generateLocalEmbedding('accounting payroll database financial backup');

assert.strictEqual(vec1.length, 128);
assert.strictEqual(vec2.length, 128);

const simRelated = cosineSimilarity(vec1, vec2);
const simUnrelated = cosineSimilarity(vec1, vec3);

assert.ok(simRelated > 0.20, `Related shell execution queries should have high similarity, got ${simRelated}`);
assert.ok(simUnrelated < 0.10, `Unrelated payroll query should have low similarity, got ${simUnrelated}`);
assert.ok(simRelated > simUnrelated * 2, 'Related query similarity must exceed unrelated query similarity');
console.log(`✔ Test 1 passed: generateLocalEmbedding & cosineSimilarity differentiated related (${simRelated}) vs unrelated (${simUnrelated}) threat queries.`);

// Test 2: initSemanticThreatCatalog
const catalog = initSemanticThreatCatalog();
assert.ok(catalog.length >= 8);
assert.ok(catalog.every(c => c.embedding && c.embedding.length === 128));
console.log(`✔ Test 2 passed: initSemanticThreatCatalog indexed ${catalog.length} vectorized MITRE threat models.`);

// Test 3: semanticThreatSearch - Search for memory dumping
const memoryQuery = 'adversaries dumping credentials from process memory';
const memResults = semanticThreatSearch(memoryQuery, { limit: 3 });

assert.ok(memResults.length > 0);
assert.strictEqual(memResults[0].id, 'T1003.001');
assert.strictEqual(memResults[0].tactic, 'Credential Access');
console.log(`✔ Test 3 passed: semanticThreatSearch accurately mapped "${memoryQuery}" to ${memResults[0].id} (${memResults[0].name}).`);

// Test 4: semanticThreatSearch - Search for ransomware encryption
const ransomQuery = 'ransomware encrypted all volumes and databases';
const ransomResults = semanticThreatSearch(ransomQuery, { limit: 3 });

assert.ok(ransomResults.length > 0);
assert.strictEqual(ransomResults[0].id, 'T1486');
assert.strictEqual(ransomResults[0].tactic, 'Impact');
console.log(`✔ Test 4 passed: semanticThreatSearch accurately mapped "${ransomQuery}" to ${ransomResults[0].id} (${ransomResults[0].name}).`);

// Test 5: semanticThreatSearch - Search for covert DNS tunneling
const dnsQuery = 'covert data exfiltration over DNS subdomains';
const dnsResults = semanticThreatSearch(dnsQuery, { limit: 3 });

assert.ok(dnsResults.length > 0);
assert.strictEqual(dnsResults[0].id, 'T1071.004');
console.log(`✔ Test 5 passed: semanticThreatSearch accurately mapped "${dnsQuery}" to ${dnsResults[0].id} (${dnsResults[0].name}).`);

// Test 6: B-50 — honest labelling, no confidencePercent, similarity kept
const labelled = semanticThreatSearch('ransomware encrypted volumes', { limit: 3 });
assert.ok(labelled.length > 0);
for (const r of labelled) {
  assert.strictEqual(r.method, 'hash-ngram');
  assert.strictEqual(r.synthetic, true);
  assert.strictEqual(r.runner, 'none');
  assert.strictEqual('confidencePercent' in r, false, 'confidencePercent must be dropped');
  assert.strictEqual(typeof r.similarityScore, 'number');
  assert.strictEqual(r.similarity, r.similarityScore);
}
console.log('✔ Test 6 passed: results labelled method hash-ngram/synthetic/runner none, no confidencePercent.');

// Test 7: B-50 — topK alias honoured (ink/MCP shape), limit/topK conflict rejected
assert.strictEqual(semanticThreatSearch('shell container', { topK: 1, minSimilarity: 0 }).length, 1);
assert.strictEqual(semanticThreatSearch('shell container', { topK: 2, minSimilarity: 0 }).length, 2);
assert.throws(() => semanticThreatSearch('shell', { limit: 1, topK: 2 }), /Conflicting limit/);
console.log('✔ Test 7 passed: topK alias honoured, conflicting limit/topK rejected.');

// Test 8: B-50 — ?? semantics + range validation (0 honoured, negatives rejected)
assert.strictEqual(semanticThreatSearch('shell container', { limit: 0 }).length, 0);
const zeroFloor = semanticThreatSearch('shell container', { limit: 100, minSimilarity: 0 });
assert.strictEqual(zeroFloor.length, catalog.length, 'minSimilarity 0 must return the whole corpus');
assert.throws(() => semanticThreatSearch('shell', { limit: -1 }), RangeError);
assert.throws(() => semanticThreatSearch('shell', { limit: 1.5 }), RangeError);
assert.throws(() => semanticThreatSearch('shell', { limit: NaN }), RangeError);
assert.throws(() => semanticThreatSearch('shell', { minSimilarity: 2 }), RangeError);
assert.throws(() => semanticThreatSearch('shell', { minSimilarity: NaN }), RangeError);
assert.deepStrictEqual(semanticThreatSearch(''), []);
assert.deepStrictEqual(semanticThreatSearch('   ', { minSimilarity: 0 }), []);
console.log('✔ Test 8 passed: limit/minSimilarity validated, 0 honoured, empty query returns [].');

// Test 9: B-67 — catalog copies: caller mutation cannot poison later searches
const poisoned = initSemanticThreatCatalog();
poisoned[0].name = 'POISONED';
poisoned[0].embedding.fill(999);
poisoned.length = 0;
const fresh = initSemanticThreatCatalog();
assert.ok(fresh.length >= 8);
assert.notStrictEqual(fresh[0].name, 'POISONED');
assert.ok(Math.abs(fresh[0].embedding[0]) <= 1);
const afterPoison = semanticThreatSearch(memoryQuery, { limit: 1 });
assert.strictEqual(afterPoison[0].id, 'T1003.001');
assert.ok(fresh.every(c => c.synthetic === true && c.runner === 'none' && c.method === 'hash-ngram'));
console.log('✔ Test 9 passed: catalog returns isolated copies; mutation does not poison searches.');

// Test 10: B-67 — dimensions bounds
assert.throws(() => generateLocalEmbedding('x', -1), RangeError);
assert.throws(() => generateLocalEmbedding('x', 0), RangeError);
assert.throws(() => generateLocalEmbedding('x', 1.5), RangeError);
assert.throws(() => generateLocalEmbedding('x', 100000), RangeError);
assert.strictEqual(generateLocalEmbedding('x', 8).length, 8);
assert.strictEqual(cosineSimilarity([NaN, 1], [1, 1]), 0);
console.log('✔ Test 10 passed: dimensions bounded, non-finite cosine fails to 0.');

console.log('🎉 All Local Offline Semantic CTI & Vector Threat Search tests passed successfully!\n');
