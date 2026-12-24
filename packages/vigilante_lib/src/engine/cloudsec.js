/**
 * Multi-Cloud Workload Identity & Entitlement Management (CIEM / CSPM)
 * Audits AWS IRSA, GCP Workload Identity, Azure Client IDs, and cloud storage bucket exposure.
 */

import { logger } from '../utils/logger.js';

/**
 * Audit cloud workload identities attached to Kubernetes ServiceAccounts and Workloads
 * @param {Array<Object>} workloads List of K8s workload or ServiceAccount manifests
 * @returns {Array<Object>} List of identity findings
 */
export function auditWorkloadIdentity(workloads = []) {
  const findings = [];

  // Name-based heuristic only: the actual attached policies/role
  // assignments are NOT inspected. Severity comes from known managed
  // policy names or whole delimited tokens (admin/root/owner/editor),
  // never raw substrings — 'notadmin-readonly' is not an admin.
  const AWS_CRITICAL_POLICIES = ['AdministratorAccess', 'PowerUserAccess', 'IAMFullAccess', 'AWSAccountManagementFullAccess'];
  const AWS_MEDIUM_POLICIES = ['AmazonS3FullAccess', 'AmazonDynamoDBFullAccess', 'AmazonSQSFullAccess', 'AmazonEC2FullAccess', 'AmazonRDSFullAccess'];
  const tokensOf = (s) => String(s).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const HEURISTIC_NOTE = 'Heuristic name match only; attached policies were not inspected.';

  for (const wl of workloads) {
    const meta = wl.metadata || {};
    const annotations = meta.annotations || {};
    const name = meta.name || 'unknown-workload';
    const namespace = meta.namespace || 'unknown';

    // 1. AWS IRSA Detection & Audit
    const awsRoleArn = annotations['eks.amazonaws.com/role-arn'];
    if (awsRoleArn) {
      const roleName = String(awsRoleArn).split('/').pop() || '';
      const tokens = tokensOf(roleName);
      let severity = 'LOW';
      let message = `Workload bound to AWS IAM Role: ${awsRoleArn}`;

      if (
        AWS_CRITICAL_POLICIES.some(p => roleName.includes(p)) ||
        tokens.some(t => ['admin', 'administrator', 'root', 'poweruser'].includes(t))
      ) {
        severity = 'CRITICAL';
        message = `High-privilege AWS IAM Role name detected: ${awsRoleArn}`;
      } else if (
        AWS_MEDIUM_POLICIES.some(p => roleName.includes(p)) ||
        tokens.some(t => ['s3', 'dynamodb', 'dynamo', 'sqs'].includes(t))
      ) {
        severity = 'MEDIUM';
      }

      findings.push({
        provider: 'AWS',
        type: 'WORKLOAD_IDENTITY_IRSA',
        resourceName: name,
        namespace,
        identityArn: awsRoleArn,
        severity,
        heuristic: true,
        assessment: 'heuristic-name-match',
        message: `${message} (${HEURISTIC_NOTE})`,
        remediation: 'Scope IAM policies to minimum required actions. Avoid AdministratorAccess.'
      });
    }

    // 2. GCP Workload Identity Detection & Audit
    const gcpSa = annotations['iam.gke.io/gcp-service-account'];
    if (gcpSa) {
      const localPart = String(gcpSa).split('@')[0];
      const tokens = tokensOf(localPart);
      let severity = 'LOW';
      let message = `Workload bound to GCP Service Account: ${gcpSa}`;

      if (
        /(^|\/)roles\/(owner|editor|iam\.securityAdmin)\b/.test(String(gcpSa)) ||
        tokens.some(t => ['admin', 'administrator', 'owner', 'editor', 'root'].includes(t))
      ) {
        severity = 'CRITICAL';
        message = `High-privilege GCP Service Account name detected: ${gcpSa}`;
      }

      findings.push({
        provider: 'GCP',
        type: 'WORKLOAD_IDENTITY_GCP',
        resourceName: name,
        namespace,
        identityArn: gcpSa,
        severity,
        heuristic: true,
        assessment: 'heuristic-name-match',
        message: `${message} (${HEURISTIC_NOTE})`,
        remediation: 'Use fine-grained IAM roles rather than Owner or Editor primitives.'
      });
    }

    // 3. Azure Workload Identity Detection. A client-id alone carries no
    // privilege information, so severity is explicitly UNKNOWN rather
    // than a fabricated LOW.
    const azureClientId = annotations['azure.workload.identity/client-id'];
    if (azureClientId) {
      findings.push({
        provider: 'AZURE',
        type: 'WORKLOAD_IDENTITY_AZURE',
        resourceName: name,
        namespace,
        identityArn: azureClientId,
        severity: 'UNKNOWN',
        heuristic: false,
        assessment: 'not-assessed',
        message: `Workload bound to Azure Entra Client ID: ${azureClientId} (privilege not assessed: role assignments are not visible from the client-id)`,
        remediation: 'Ensure App Registration has least-privilege Graph and ARM permissions.'
      });
    }
  }

  return findings;
}

/**
 * Encryption algorithms / key references that count as an explicit
 * encryption signal. Anything else — an empty object, 'none',
 * 'disabled', or an unrecognized string — is the absence of
 * encryption, not encryption.
 */
const KNOWN_SSE_ALGORITHMS = new Set([
  'aes256',
  'aes-256',
  'aes-256-gcm',
  'aws:kms',
  'sse-s3',
  'sse-kms',
  'sse-c',
  'kms',
  'customer-managed',
  'google-managed',
  'microsoft.keyvault'
]);

const KMS_KEY_FIELDS = [
  'kmsKeyId',
  'kmsMasterKeyID',
  'kmsKeyArn',
  'defaultKmsKeyName',
  'keyVaultUri',
  'keyId'
];

/**
 * Does this value positively assert server-side encryption?
 * `true` and a recognized algorithm/KMS reference count; `false`,
 * `null`, `''`, `{}`, `'none'`, `'disabled'` and anything unrecognized
 * do not.
 * @param {*} enc The encryption / sse value from a bucket config
 * @returns {boolean}
 */
const DISABLED_SSE_VALUES = new Set(['none', 'disabled', 'off', 'false', 'no']);

/**
 * Does this value explicitly assert encryption is OFF? An explicit
 * negative (sseAlgorithm 'none'/'disabled', enabled:false) wins over
 * any positive signal in the same config — contradictory configs fail
 * closed instead of counting as encrypted.
 */
export function encryptionExplicitlyDisabled(enc) {
  if (enc === false) return true;
  if (typeof enc === 'string') return DISABLED_SSE_VALUES.has(enc.trim().toLowerCase());
  if (enc !== null && typeof enc === 'object') {
    if (enc.enabled === false) return true;
    const algo = typeof enc.sseAlgorithm === 'string' ? enc.sseAlgorithm.trim().toLowerCase() : '';
    if (algo && DISABLED_SSE_VALUES.has(algo)) return true;
  }
  return false;
}

export function encryptionSignalPresent(enc) {
  if (encryptionExplicitlyDisabled(enc)) return false;
  if (enc === true) return true;
  if (typeof enc === 'string') {
    return KNOWN_SSE_ALGORITHMS.has(enc.trim().toLowerCase());
  }
  if (enc !== null && typeof enc === 'object') {
    const algo = typeof enc.sseAlgorithm === 'string' ? enc.sseAlgorithm.trim().toLowerCase() : '';
    // A present-but-unrecognized algorithm is not encryption, even if
    // enabled:true or a key reference rides along (fail closed).
    if (algo) return KNOWN_SSE_ALGORITHMS.has(algo);
    if (enc.enabled === true) return true;
    for (const key of KMS_KEY_FIELDS) {
      if (typeof enc[key] === 'string' && enc[key].length > 0) return true;
    }
    return false;
  }
  return false;
}

/**
 * Audit Cloud Storage configurations for public exposure and encryption gaps
 * @param {Array<Object>} storageConfigs List of bucket configurations (AWS S3, GCP GCS, Azure Blob)
 * @returns {Array<Object>} Storage security findings
 */
export function auditCloudStorageExposure(storageConfigs = []) {
  const findings = [];

  // A grant exposes the bucket publicly when it names allUsers /
  // allAuthenticatedUsers — as a bare string (GCS ACL entries) OR inside
  // a grant object (GCS {entity: 'allUsers'}, AWS {grantee URI:
  // '.../groups/global/AllUsers'}). Scanning only bare strings missed
  // every real object-shaped grant.
  // Iterative, depth/node-capped, cycle-safe scan: caller-supplied
  // grant JSON must not stack-overflow the tool. A grant too deep or
  // too large to fully inspect fails closed (treated as public).
  const MAX_GRANT_DEPTH = 32;
  const MAX_GRANT_NODES = 10000;
  const grantIsPublic = (grant) => {
    const seen = new Set();
    const stack = [{ value: grant, depth: 0 }];
    let nodes = 0;
    while (stack.length > 0) {
      const { value, depth } = stack.pop();
      if (++nodes > MAX_GRANT_NODES || depth > MAX_GRANT_DEPTH) return true;
      if (typeof value === 'string') {
        if (value === 'allUsers' || value === 'allAuthenticatedUsers' || value.includes('global/AllUsers') || value.includes('global/AuthenticatedUsers')) {
          return true;
        }
      } else if (value && typeof value === 'object') {
        if (seen.has(value)) continue;
        seen.add(value);
        const children = Array.isArray(value) ? value : Object.values(value);
        for (const child of children) stack.push({ value: child, depth: depth + 1 });
      }
    }
    return false;
  };

  for (const b of storageConfigs) {
    const bucketName = b.bucketName || b.name || 'unnamed-bucket';
    const provider = b.provider || 'AWS';

    // Check 1: Public Read Exposure. (publicAccessBlock === false ALONE
    // no longer flags a bucket: it merely means the safety net is off —
    // without a public grant or an explicit public flag there is no
    // exposure, and flagging it cried wolf on private buckets.)
    const hasPublicGrant = Array.isArray(b.grants) && b.grants.some(grantIsPublic);
    if (b.isPublic || b.publicRead || hasPublicGrant) {
      findings.push({
        provider,
        type: 'STORAGE_PUBLIC_READ',
        resourceName: bucketName,
        severity: 'CRITICAL',
        message: `Storage bucket '${bucketName}' is publicly accessible over the internet`,
        remediation: 'Enable Block Public Access (AWS S3) or Public Access Prevention (GCP GCS).'
      });
    }

    // Check 2: Missing Server-Side Encryption. Only an explicit,
    // recognized encryption signal counts as encrypted. An empty or
    // unknown config — {} , 'none', 'disabled', or any unrecognized
    // string — is NOT encryption: treating it as encrypted cleared
    // buckets that have no encryption at all (fail-open in reverse).
    const explicitlyDisabled = encryptionExplicitlyDisabled(b.encryption)
      || encryptionExplicitlyDisabled(b.sse)
      || b.encryptionEnabled === false;
    const isEncrypted = !explicitlyDisabled && (b.encryptionEnabled === true
      || encryptionSignalPresent(b.encryption)
      || encryptionSignalPresent(b.sse));
    if (!isEncrypted) {
      findings.push({
        provider,
        type: 'STORAGE_UNENCRYPTED',
        resourceName: bucketName,
        severity: 'HIGH',
        message: `Storage bucket '${bucketName}' lacks default server-side encryption (SSE-KMS)`,
        remediation: 'Enable default KMS encryption on the storage bucket.'
      });
    }

    // Check 3: Versioning. Only an explicit enabled signal passes;
    // absent/unknown state is its own finding (fail closed, consistent
    // with the encryption stance) instead of silently passing.
    const versioningState = (() => {
      const raw = b.versioning ?? b.versioningEnabled;
      if (raw === true) return 'enabled';
      if (raw === false) return 'disabled';
      if (typeof raw === 'string') {
        const v = raw.trim().toLowerCase();
        if (v === 'enabled' || v === 'true') return 'enabled';
        if (v === 'suspended' || v === 'disabled' || v === 'false') return 'disabled';
        return 'unknown';
      }
      if (raw && typeof raw === 'object') {
        const status = String(raw.status || raw.state || '').trim().toLowerCase();
        if (status === 'enabled') return 'enabled';
        if (status === 'suspended' || status === 'disabled') return 'disabled';
      }
      return 'unknown';
    })();
    if (versioningState === 'disabled') {
      findings.push({
        provider,
        type: 'STORAGE_NO_VERSIONING',
        resourceName: bucketName,
        severity: 'MEDIUM',
        message: `Storage bucket '${bucketName}' does not have object versioning enabled`,
        remediation: 'Enable versioning and object locks to protect against ransomware.'
      });
    } else if (versioningState === 'unknown') {
      findings.push({
        provider,
        type: 'STORAGE_VERSIONING_UNKNOWN',
        resourceName: bucketName,
        severity: 'MEDIUM',
        message: `Storage bucket '${bucketName}' versioning state is unknown/not reported; treated as not enabled until verified`,
        remediation: 'Report the bucket versioning state and enable versioning and object locks to protect against ransomware.'
      });
    }
  }

  return findings;
}

/**
 * Calculate composite Cloud Security risk score (0-100)
 * @param {Array<Object>} allFindings 
 * @returns {Object} Score and risk tier
 */
export function calculateCloudRiskScore(allFindings = []) {
  let score = 0;
  for (const f of allFindings) {
    // Normalize casing: a lowercase 'critical' from an external producer
    // must score and count like 'CRITICAL', not fall through to +3.
    const sev = String(f.severity || '').toUpperCase();
    if (sev === 'CRITICAL') score += 35;
    else if (sev === 'HIGH') score += 20;
    else if (sev === 'MEDIUM') score += 10;
    else score += 3;
  }

  score = Math.min(score, 100);
  let tier = 'CLEAN';
  if (score >= 75) tier = 'CRITICAL';
  else if (score >= 50) tier = 'HIGH';
  else if (score >= 25) tier = 'MEDIUM';
  else if (score > 0) tier = 'LOW';

  return {
    score,
    tier,
    findingsCount: allFindings.length,
    criticalCount: allFindings.filter(f => String(f.severity || '').toUpperCase() === 'CRITICAL').length,
    highCount: allFindings.filter(f => String(f.severity || '').toUpperCase() === 'HIGH').length
  };
}

/**
 * Generate formatted Markdown CSPM & CIEM Report
 * @param {Array<Object>} identityFindings 
 * @param {Array<Object>} storageFindings 
 * @returns {string} Markdown report
 */
export function generateCloudSecReport(identityFindings = [], storageFindings = []) {
  const allFindings = [...identityFindings, ...storageFindings];
  const risk = calculateCloudRiskScore(allFindings);

  return `# ☁️ Multi-Cloud Workload Identity & CSPM Security Report

**Composite Cloud Risk**: **${risk.score}/100** [**${risk.tier}**]  
**Total Cloud Findings**: ${risk.findingsCount} (Critical: ${risk.criticalCount}, High: ${risk.highCount})  
**Timestamp**: ${new Date().toISOString()}  

---

## 🔑 Workload Identity & Cloud Entitlement (CIEM)

| Workload | Provider | Identity ARN / SA | Severity | Finding |
| :--- | :--- | :--- | :--- | :--- |
${identityFindings.length > 0
  ? identityFindings.map(f => `| \`${f.resourceName}\` | ${f.provider} | \`${f.identityArn}\` | **${f.severity}** | ${f.message} |`).join('\n')
  : '| *None* | - | - | - | No over-privileged identities detected |'}

---

## 🪣 Cloud Storage Posture (CSPM)

| Bucket Name | Provider | Severity | Finding | Remediation |
| :--- | :--- | :--- | :--- | :--- |
${storageFindings.length > 0
  ? storageFindings.map(f => `| \`${f.resourceName}\` | ${f.provider} | **${f.severity}** | ${f.message} | ${f.remediation} |`).join('\n')
  : '| *None* | - | - | No storage misconfigurations detected | - |'}

---

*Generated autonomously by Vigilante CloudSec Engine.*
`;
}
