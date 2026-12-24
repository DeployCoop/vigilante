import assert from 'node:assert';
import {
  auditWorkloadIdentity,
  auditCloudStorageExposure,
  calculateCloudRiskScore,
  generateCloudSecReport
} from '../src/engine/cloudsec.js';

async function runTests() {
  console.log('🧪 Testing Multi-Cloud Workload Identity & CSPM Engine...');

  const mockWorkloads = [
    {
      metadata: {
        name: 'payment-svc',
        namespace: 'prod',
        annotations: {
          'eks.amazonaws.com/role-arn': 'arn:aws:iam::123456789012:role/AdministratorAccessRole'
        }
      }
    },
    {
      metadata: {
        name: 'analytics-worker',
        namespace: 'data',
        annotations: {
          'iam.gke.io/gcp-service-account': 'bigquery-runner@gcp-project.iam.gserviceaccount.com'
        }
      }
    },
    {
      metadata: {
        name: 'frontend-app',
        namespace: 'web',
        annotations: {
          'azure.workload.identity/client-id': 'e8b0a991-81d3-455b-9f93-c90d0b04c865'
        }
      }
    }
  ];

  // Test 1: Audit Workload Identities
  const idFindings = auditWorkloadIdentity(mockWorkloads);
  if (idFindings.length !== 3) throw new Error(`Expected 3 identity findings, got: ${idFindings.length}`);
  const adminFinding = idFindings.find(f => f.severity === 'CRITICAL');
  if (!adminFinding || !adminFinding.identityArn.includes('AdministratorAccessRole')) {
    throw new Error('Failed to flag high-privilege AWS IAM administrator role');
  }
  console.log(`✔ Test 1 passed: Workload identity audit completed (flagged ${adminFinding.severity} AWS role).`);

  // Test 2: Audit Cloud Storage Exposures
  const mockBuckets = [
    {
      bucketName: 'customer-backups-2024',
      provider: 'AWS',
      publicAccessBlock: false,
      isPublic: true,
      encryptionEnabled: true,
      versioning: true
    },
    {
      bucketName: 'app-static-assets',
      provider: 'GCP',
      publicRead: false,
      encryptionEnabled: false,
      versioning: false
    }
  ];

  const storageFindings = auditCloudStorageExposure(mockBuckets);
  if (storageFindings.length !== 3) throw new Error(`Expected 3 storage findings, got: ${storageFindings.length}`);
  const publicFinding = storageFindings.find(f => f.type === 'STORAGE_PUBLIC_READ');
  if (!publicFinding || publicFinding.severity !== 'CRITICAL') {
    throw new Error('Failed to flag public bucket exposure as CRITICAL');
  }
  console.log(`✔ Test 2 passed: Cloud storage audit flagged ${storageFindings.length} configuration gaps.`);

  // Test 3: Composite Cloud Risk Score
  const allFindings = [...idFindings, ...storageFindings];
  const risk = calculateCloudRiskScore(allFindings);
  if (risk.score < 50 || risk.tier !== 'CRITICAL') {
    throw new Error(`Expected CRITICAL risk tier, got: ${risk.tier} (${risk.score})`);
  }
  console.log(`✔ Test 3 passed: Composite cloud risk score calculated: ${risk.score}/100 [${risk.tier}].`);

  // Test 4: Generate Markdown Report
  const report = generateCloudSecReport(idFindings, storageFindings);
  if (!report.includes('Multi-Cloud Workload Identity') || !report.includes('AdministratorAccessRole')) {
    throw new Error('Invalid Markdown report');
  }
  console.log('✔ Test 4 passed: Executive Markdown cloud security report generated.');

  // Test 5: R42 — encryption is fail-closed. Only an explicit, recognized
  // signal counts as encrypted; empty/unknown configs must flag
  // STORAGE_UNENCRYPTED instead of being silently cleared.
  const encBuckets = [
    { bucketName: 'empty-obj', provider: 'AWS', versioning: true, encryption: {} },
    { bucketName: 'none-str', provider: 'AWS', versioning: true, encryption: 'none' },
    { bucketName: 'disabled-str', provider: 'AWS', versioning: true, encryption: 'disabled' },
    { bucketName: 'unknown-str', provider: 'AWS', versioning: true, encryption: 'rot13' },
    { bucketName: 'disabled-obj', provider: 'AWS', versioning: true, encryption: { enabled: false } },
    { bucketName: 'aes256-str', provider: 'AWS', versioning: true, encryption: 'AES256' },
    { bucketName: 'enabled-obj', provider: 'AWS', versioning: true, encryption: { enabled: true } },
    { bucketName: 'kms-obj', provider: 'AWS', versioning: true, encryption: { sseAlgorithm: 'aws:kms', kmsKeyId: 'arn:aws:kms:us-east-1:123:key/abc' } },
    { bucketName: 'sse-field', provider: 'AWS', versioning: true, sse: 'AES256' }
  ];
  const encFindings = auditCloudStorageExposure(encBuckets);
  const unencrypted = encFindings.filter(f => f.type === 'STORAGE_UNENCRYPTED').map(f => f.resourceName).sort();
  assert.deepStrictEqual(
    unencrypted,
    ['disabled-obj', 'disabled-str', 'empty-obj', 'none-str', 'unknown-str'],
    `Empty/unknown encryption configs must flag STORAGE_UNENCRYPTED, got: ${unencrypted.join(', ')}`
  );
  assert.strictEqual(encFindings.length, 5, `Only the 5 unencrypted buckets must flag, got ${encFindings.length} findings`);
  console.log('✔ Test 5 passed: Encryption check is fail-closed (empty/unknown configs flagged, recognized signals clear).');

  // Test 6 (A-17): sseAlgorithm none wins over enabled; unknown
  // versioning is a finding; deep/cyclic grants do not overflow.
  const noneWins = auditCloudStorageExposure([
    { bucketName: 'none-wins', provider: 'AWS', versioning: true, encryption: { enabled: true, sseAlgorithm: 'none' } },
    { bucketName: 'unknown-algo', provider: 'AWS', versioning: true, encryption: { enabled: true, sseAlgorithm: 'rot13' } }
  ]);
  assert.deepStrictEqual(
    noneWins.filter(f => f.type === 'STORAGE_UNENCRYPTED').map(f => f.resourceName).sort(),
    ['none-wins', 'unknown-algo']
  );

  const versioning = auditCloudStorageExposure([
    { bucketName: 'v-unknown', provider: 'AWS', encryptionEnabled: true },
    { bucketName: 'v-suspended', provider: 'AWS', encryptionEnabled: true, versioning: 'Suspended' },
    { bucketName: 'v-enabled', provider: 'AWS', encryptionEnabled: true, versioning: 'Enabled' }
  ]);
  assert.ok(versioning.some(f => f.resourceName === 'v-unknown' && f.type === 'STORAGE_VERSIONING_UNKNOWN'));
  assert.ok(versioning.some(f => f.resourceName === 'v-suspended' && f.type === 'STORAGE_NO_VERSIONING'));
  assert.ok(!versioning.some(f => f.resourceName === 'v-enabled'));

  let deepGrant = { entity: 'user-1' };
  for (let i = 0; i < 5000; i++) deepGrant = { nested: deepGrant };
  const cyclicGrant = { entity: 'user-2' };
  cyclicGrant.self = cyclicGrant;
  const grantFindings = auditCloudStorageExposure([
    { bucketName: 'deep', provider: 'AWS', encryptionEnabled: true, versioning: true, grants: [deepGrant] },
    { bucketName: 'cyclic', provider: 'AWS', encryptionEnabled: true, versioning: true, grants: [cyclicGrant] }
  ]);
  assert.ok(grantFindings.some(f => f.resourceName === 'deep' && f.type === 'STORAGE_PUBLIC_READ'),
    'uninspectably deep grant fails closed as public');
  assert.ok(!grantFindings.some(f => f.resourceName === 'cyclic'), 'cyclic private grant terminates without flagging');
  console.log('✔ Test 6 passed: explicit-none encryption wins, unknown versioning flagged, grant scan capped/cycle-safe.');

  // Test 7 (A-23): identity severity by known policy/token, heuristic
  // labeled; Azure explicitly unknown.
  const identity = auditWorkloadIdentity([
    { metadata: { name: 'a', namespace: 'prod', annotations: { 'eks.amazonaws.com/role-arn': 'arn:aws:iam::123456789012:role/notadmin-readonly' } } },
    { metadata: { name: 'b', namespace: 'prod', annotations: { 'eks.amazonaws.com/role-arn': 'arn:aws:iam::123456789012:role/PowerUserAccess' } } },
    { metadata: { name: 'c', namespace: 'prod', annotations: { 'iam.gke.io/gcp-service-account': 'notowner-reader@proj.iam.gserviceaccount.com' } } },
    { metadata: { name: 'd', namespace: 'prod', annotations: { 'iam.gke.io/gcp-service-account': 'owner@proj.iam.gserviceaccount.com' } } },
    { metadata: { name: 'e', namespace: 'prod', annotations: { 'azure.workload.identity/client-id': 'e8b0a991-81d3-455b-9f93-c90d0b04c865' } } }
  ]);
  const byName = Object.fromEntries(identity.map(f => [f.resourceName, f]));
  assert.strictEqual(byName.a.severity, 'LOW', 'notadmin-readonly is not admin');
  assert.strictEqual(byName.b.severity, 'CRITICAL');
  assert.strictEqual(byName.c.severity, 'LOW', 'notowner-reader is not owner');
  assert.strictEqual(byName.d.severity, 'CRITICAL');
  assert.strictEqual(byName.e.severity, 'UNKNOWN', 'Azure client-id privilege explicitly unknown');
  assert.strictEqual(byName.e.assessment, 'not-assessed');
  assert.strictEqual(byName.b.heuristic, true);
  assert.ok(byName.b.message.includes('Heuristic name match'));
  console.log('✔ Test 7 passed: identity severity uses known policies/tokens, heuristic labeled, Azure unknown.');

  console.log('🎉 ALL 7 CLOUD SECURITY TESTS PASSED SUCCESSFULLY!\n');
}

runTests().catch(err => {
  console.error('❌ CloudSec test failure:', err);
  process.exit(1);
});
