import crypto from 'node:crypto';
import {
  generateCycloneDxSbom,
  generateSpdxSbom,
  verifyCosignSignature,
  evaluateSupplyChainPolicy
} from '../src/engine/supplychain.js';

async function runTests() {
  console.log('🧪 Testing Supply Chain Security, SBOM & Cosign Attestation Engine...');

  // Hashes are real 64-hex SHA-256 digests: short placeholder hashes are
  // now rejected instead of being labelled SHA-256 (B-36, intentional).
  const mockPackages = [
    { name: 'express', version: '4.19.2', ecosystem: 'npm', license: 'MIT', hash: 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2' },
    { name: 'lodash', version: '4.17.21', ecosystem: 'npm', license: 'MIT', hash: 'f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5' },
    { name: 'insecure-addon', version: 'latest', ecosystem: 'npm', license: 'GPL-3.0' }
  ];

  // Test 1: CycloneDX v1.5 SBOM Generation
  const cdx = generateCycloneDxSbom(mockPackages, { imageName: 'auth-service', imageTag: 'v1.2.0' });
  if (cdx.bomFormat !== 'CycloneDX' || cdx.specVersion !== '1.5' || cdx.components.length !== 3) {
    throw new Error('Failed to generate valid CycloneDX v1.5 SBOM');
  }
  console.log(`✔ Test 1 passed: Generated valid CycloneDX v1.5 SBOM with ${cdx.components.length} components.`);

  // Test 2: SPDX v2.3 SBOM Generation
  const spdx = generateSpdxSbom(mockPackages, { imageName: 'auth-service' });
  if (spdx.spdxVersion !== 'SPDX-2.3' || spdx.packages.length !== 3) {
    throw new Error('Failed to generate valid SPDX v2.3 SBOM');
  }
  console.log(`✔ Test 2 passed: Generated valid SPDX v2.3 SBOM with ${spdx.packages.length} packages.`);

  // Test 3: Cosign Signature Verification
  const imageDigest = 'sha256:4f5a89b7829d67bc11eef453982';
  const claimJson = JSON.stringify({
    critical: {
      identity: { 'docker-reference': 'registry.vigilante.local/auth-service' },
      image: { 'docker-manifest-digest': imageDigest },
      type: 'cosign container image signature'
    },
    optional: { timestamp: new Date().toISOString() }
  });

  const encodedPayload = Buffer.from(claimJson).toString('base64');

  // Real RSA signature over the payload, verified against the public key.
  // (This test previously used a mock signature with no key at all and
  // expected success — the fail-open behavior removed from the engine.)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const signer = crypto.createSign('SHA256');
  signer.update(encodedPayload);
  signer.end();
  const realSignature = signer.sign(privateKey, 'base64');

  const verifyResult = verifyCosignSignature(imageDigest, {
    payload: encodedPayload,
    signature: realSignature
  }, publicKey);

  // B-35 (intentional): docker-reference is the signer identity, not an
  // issuer; issuer is null when the claim carries none.
  if (!verifyResult.verified || verifyResult.identity !== 'registry.vigilante.local/auth-service' || verifyResult.issuer !== null) {
    throw new Error(`Cosign signature verification failed: ${verifyResult.error}`);
  }

  // The same claim without a public key must fail closed
  const noKeyResult = verifyCosignSignature(imageDigest, {
    payload: encodedPayload,
    signature: realSignature
  });
  if (noKeyResult.verified) {
    throw new Error('Cosign verification without a public key must not succeed');
  }
  console.log(`✔ Test 3 passed: Verified Cosign container image claim digest for: ${verifyResult.identity}.`);

  // Test 4: Supply Chain Admission Policy Evaluation
  const policyResult = evaluateSupplyChainPolicy(cdx, { bannedLicenses: ['GPL-3.0'] });
  if (policyResult.passed !== false || policyResult.violations.length !== 2) {
    throw new Error(`Expected policy failure with 2 violations, got: ${policyResult.violations.length}`);
  }
  const licenseViolation = policyResult.violations.find(v => v.type === 'BANNED_LICENSE');
  const unpinnedViolation = policyResult.violations.find(v => v.type === 'UNPINNED_DEPENDENCY');

  if (!licenseViolation || !unpinnedViolation) {
    throw new Error('Missing expected policy violations');
  }
  console.log(`✔ Test 4 passed: Supply chain admission policy flagged 2 violations (Banned License & Unpinned Dependency).`);

  // Test 5 (B-8 regression, High): policy fails closed — empty SBOM,
  // critical vulnerabilities vs cap, banned license in any position /
  // expression / name field / -only form.
  const emptyPolicy = evaluateSupplyChainPolicy({});
  if (emptyPolicy.passed !== false || emptyPolicy.status !== 'UNKNOWN' || emptyPolicy.score !== null) {
    throw new Error(`Empty SBOM must fail closed as UNKNOWN, got ${JSON.stringify(emptyPolicy)}`);
  }
  const emptyComponents = evaluateSupplyChainPolicy({ bomFormat: 'CycloneDX', components: [] });
  if (emptyComponents.passed !== false || emptyComponents.status !== 'UNKNOWN') {
    throw new Error('SBOM with zero components must not pass');
  }
  const sneakySbom = {
    bomFormat: 'CycloneDX',
    components: [
      { name: 'a', version: '1.0.0', licenses: [{ license: { id: 'MIT' } }, { license: { id: 'GPL-3.0-only' } }] },
      { name: 'b', version: '1.0.0', licenses: [{ expression: 'MIT AND AGPL-3.0-or-later' }] },
      { name: 'c', version: '1.0.0', licenses: [{ license: { name: 'GNU General Public License v3.0' } }] }
    ],
    vulnerabilities: [{ id: 'CVE-0000-1', ratings: [{ severity: 'critical', score: 9.8 }] }]
  };
  const sneakyPolicy = evaluateSupplyChainPolicy(sneakySbom, { maxCriticalVulnerabilities: 0 });
  const bannedCount = sneakyPolicy.violations.filter(v => v.type === 'BANNED_LICENSE').length;
  if (sneakyPolicy.passed !== false || bannedCount !== 3
    || !sneakyPolicy.violations.some(v => v.type === 'CRITICAL_VULNERABILITIES_EXCEEDED')
    || sneakyPolicy.summary.criticalVulnerabilities !== 1) {
    throw new Error(`B-8 regression: expected 3 banned-license + critical-vuln violations, got ${JSON.stringify(sneakyPolicy.violations)}`);
  }
  const withinCap = evaluateSupplyChainPolicy(
    { components: [{ name: 'ok', version: '1.0.0', licenses: [{ license: { id: 'MIT' } }] }],
      vulnerabilities: [{ severity: 'critical' }] },
    { maxCriticalVulnerabilities: 1 }
  );
  if (withinCap.passed !== true || withinCap.status !== 'PASSED') {
    throw new Error(`Critical vuln within cap should pass, got ${JSON.stringify(withinCap)}`);
  }
  console.log('✔ Test 5 passed: B-8 policy fails closed on empty SBOM, counts critical vulns vs cap, checks all licenses/expressions/names.');

  // Test 6 (B-35): cosign claim type/identity checked, issuer/timestamp
  // never fabricated, Ed25519 supported.
  const claimFor = (overrides) => Buffer.from(JSON.stringify({
    critical: {
      identity: { 'docker-reference': 'registry.example/app' },
      image: { 'docker-manifest-digest': imageDigest },
      type: 'cosign container image signature',
      ...overrides
    },
    optional: {}
  })).toString('base64');
  const signWith = (payload, key, alg) => {
    if (alg === 'ed25519') return crypto.sign(null, Buffer.from(payload), key).toString('base64');
    const s = crypto.createSign('SHA256'); s.update(payload); s.end();
    return s.sign(key, 'base64');
  };
  const badTypePayload = claimFor({ type: 'not-cosign' });
  const badType = verifyCosignSignature(imageDigest,
    { payload: badTypePayload, signature: signWith(badTypePayload, privateKey) }, publicKey);
  if (badType.verified !== false) throw new Error('Non-cosign claim type must not verify');
  const noIdentityPayload = claimFor({ identity: {} });
  const noIdentity = verifyCosignSignature(imageDigest,
    { payload: noIdentityPayload, signature: signWith(noIdentityPayload, privateKey) }, publicKey);
  if (noIdentity.verified !== false) throw new Error('Claim without docker-reference identity must not verify');
  const noOptionalPayload = claimFor({});
  const noOptional = verifyCosignSignature(imageDigest,
    { payload: noOptionalPayload, signature: signWith(noOptionalPayload, privateKey) }, publicKey);
  if (!noOptional.verified || noOptional.issuer !== null || noOptional.timestamp !== null) {
    throw new Error(`Absent issuer/timestamp must be null, got ${JSON.stringify(noOptional)}`);
  }
  const ed = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const edResult = verifyCosignSignature(imageDigest,
    { payload: noOptionalPayload, signature: signWith(noOptionalPayload, ed.privateKey, 'ed25519') }, ed.publicKey);
  if (!edResult.verified) throw new Error(`Ed25519 cosign verification failed: ${edResult.error}`);
  console.log('✔ Test 6 passed: B-35 cosign type/identity checked, issuer/timestamp null when absent, Ed25519 verifies.');

  // Test 7 (B-36/B-61): caller metadata names honoured, purl encoding,
  // hash/name/version validation, spec-valid SPDX ids.
  const named = generateCycloneDxSbom(
    [{ name: '@scope/pkg', version: '1.0.0+build', ecosystem: 'npm', license: 'MIT' }],
    { componentName: 'my-service' }
  );
  if (named.metadata.component.name !== 'my-service' || 'version' in named.metadata.component) {
    throw new Error(`componentName must be honoured without fabricated version, got ${JSON.stringify(named.metadata.component)}`);
  }
  if (named.components[0].purl !== 'pkg:npm/%40scope/pkg@1.0.0%2Bbuild') {
    throw new Error(`Scoped purl must be encoded, got ${named.components[0].purl}`);
  }
  const spdxNamed = generateSpdxSbom(mockPackages, { documentName: 'my doc/with spaces' });
  if (spdxNamed.name !== 'my doc/with spaces' || spdxNamed.SPDXID !== 'SPDXRef-DOCUMENT'
    || spdxNamed.documentNamespace.includes(' ') || spdxNamed.documentNamespace.includes('with spaces')
    || !spdxNamed.packages.every(p => /^SPDXRef-[A-Za-z0-9.-]+$/.test(p.SPDXID))) {
    throw new Error(`SPDX ids/namespace must be spec-valid, got ${JSON.stringify(spdxNamed)}`);
  }
  for (const bad of [
    [{ version: '1.0.0' }],
    [{ name: 'x' }],
    [{ name: 'x', version: '1.0.0', hash: 'a1b2c3' }],
    [{ name: 'x', version: '1.0.0', license: 'MIT; rm -rf' }]
  ]) {
    let threw = false;
    try { generateCycloneDxSbom(bad, {}); } catch { threw = true; }
    if (!threw) throw new Error(`Invalid manifest must be rejected: ${JSON.stringify(bad)}`);
  }
  console.log('✔ Test 7 passed: B-36/B-61 metadata names honoured, purls encoded, invalid manifests rejected, SPDX ids spec-valid.');

  console.log('🎉 ALL 7 SUPPLY CHAIN ENGINE TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ Supply Chain test failure:', err);
  process.exit(1);
});
