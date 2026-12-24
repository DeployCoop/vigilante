/**
 * Supply Chain Security, SBOM & Container Image Attestation Engine
 * Generates CycloneDX and SPDX Software Bill of Materials (SBOMs),
 * verifies Cosign / Sigstore container cryptographic signatures, and evaluates admission policies.
 *
 * Honesty rules (sweep4 B-8/B-35/B-36/B-61): policy evaluation fails closed
 * on empty/unrecognized SBOMs (status UNKNOWN, never a fabricated pass);
 * cosign verification never invents an issuer or timestamp; SBOM generation
 * validates caller-supplied hashes/purls/licenses instead of emitting
 * unvalidated values under a placeholder identity.
 */

import crypto from 'node:crypto';
import { logger } from '../utils/logger.js';

const COMPONENT_TYPES = new Set([
  'application', 'framework', 'library', 'container', 'platform',
  'operating-system', 'device', 'device-driver', 'firmware', 'file',
  'archive', 'machine-learning-model', 'data', 'cryptographic-asset'
]);

// Small set of common SPDX ids; anything else is emitted as a license *name*
// (CycloneDX `id` must be a valid SPDX id, `name` may be free text).
const KNOWN_SPDX_IDS = new Set([
  'MIT', 'MIT-0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0',
  'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-only', 'GPL-3.0-or-later',
  'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later',
  'AGPL-3.0-only', 'AGPL-3.0-or-later', 'MPL-2.0', 'EPL-1.0', 'EPL-2.0',
  'CC0-1.0', 'Unlicense', 'Zlib', 'BSL-1.0', 'Python-2.0', 'Artistic-2.0',
  'EUPL-1.2', 'MS-PL', 'PostgreSQL', 'OpenSSL', 'SSLeay', 'curl'
]);

function asNonEmptyString(value) {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

/**
 * Resolve SBOM document/component identity from any of the field names
 * callers actually use (B-36: MCP/CLI pass componentName/documentName,
 * this engine historically read only imageName/imageTag and silently
 * emitted container-image:latest). Absent identity is UNKNOWN with no
 * fabricated version, never a placeholder that looks pinned.
 */
function resolveMetadata(metadata) {
  const meta = metadata && typeof metadata === 'object' ? metadata : {};
  const name = asNonEmptyString(meta.imageName) || asNonEmptyString(meta.componentName)
    || asNonEmptyString(meta.documentName) || asNonEmptyString(meta.name) || null;
  const version = asNonEmptyString(meta.imageTag) || asNonEmptyString(meta.componentVersion)
    || asNonEmptyString(meta.version) || asNonEmptyString(meta.tag) || null;
  return { name, version };
}

function validateManifests(packageManifests) {
  if (!Array.isArray(packageManifests)) {
    throw new TypeError('packageManifests must be an array of { name, version, ... }');
  }
  return packageManifests.map((pkg, idx) => {
    if (!pkg || typeof pkg !== 'object') {
      throw new TypeError(`packageManifests[${idx}] must be an object with name and version`);
    }
    const name = asNonEmptyString(pkg.name);
    const version = asNonEmptyString(pkg.version);
    if (!name || !version) {
      throw new TypeError(`packageManifests[${idx}] is missing a non-empty name or version; refusing to emit an SBOM entry for an unidentified package`);
    }
    let hash = null;
    if (pkg.hash != null && pkg.hash !== '') {
      hash = String(pkg.hash).trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(hash)) {
        throw new TypeError(`packageManifests[${idx}] (${name}) hash is not a 64-hex-character SHA-256 digest; refusing to label it SHA-256`);
      }
    }
    let license = null;
    if (pkg.license != null && pkg.license !== '') {
      license = String(pkg.license).trim();
      // SPDX ids/expressions: letters, digits, '.', '-', '+', ':', parens, spaces.
      if (!/^[A-Za-z0-9.+:\-() ]+$/.test(license)) {
        throw new TypeError(`packageManifests[${idx}] (${name}) license contains characters invalid in an SPDX id/expression`);
      }
    }
    return { ...pkg, name, version, hash, license };
  });
}

function buildPurl(pkg) {
  if (pkg.purl != null && pkg.purl !== '') {
    const purl = String(pkg.purl).trim();
    if (!/^pkg:[a-z0-9.+-]+\/[^\s]+@[^\s]+$/.test(purl)) {
      throw new TypeError(`package ${pkg.name} supplied a malformed purl; expected pkg:<type>/<name>@<version>`);
    }
    return purl;
  }
  const ecosystemRaw = asNonEmptyString(pkg.ecosystem) || 'generic';
  const ecosystem = ecosystemRaw.toLowerCase();
  if (!/^[a-z0-9.+-]+$/.test(ecosystem)) {
    throw new TypeError(`package ${pkg.name} has an invalid ecosystem for a purl: ${ecosystemRaw}`);
  }
  // Encode each path segment so scoped names (@scope/name), slashes and
  // '@' cannot break or ambiguate the purl (B-36).
  const namePath = pkg.name.split('/').map(seg => encodeURIComponent(seg)).join('/');
  return `pkg:${ecosystem}/${namePath}@${encodeURIComponent(pkg.version)}`;
}

function cycloneDxLicenses(license) {
  if (!license) return [];
  if (/\b(AND|OR|WITH)\b/.test(license) || license.includes('(')) {
    return [{ expression: license }];
  }
  if (KNOWN_SPDX_IDS.has(license)) return [{ license: { id: license } }];
  return [{ license: { name: license } }];
}

/**
 * Generate a standard CycloneDX v1.5 JSON Software Bill of Materials (SBOM)
 * @param {Array<Object>} packageManifests List of { name, version, type, license, hash }
 * @param {Object} [metadata={}] { imageName|componentName|documentName, imageTag|version }
 * @returns {Object} CycloneDX v1.5 SBOM JSON structure
 */
export function generateCycloneDxSbom(packageManifests = [], metadata = {}) {
  const packages = validateManifests(packageManifests);
  const { name, version } = resolveMetadata(metadata);

  const components = packages.map(pkg => ({
    type: COMPONENT_TYPES.has(pkg.type) ? pkg.type : 'library',
    name: pkg.name,
    version: pkg.version,
    purl: buildPurl(pkg),
    licenses: cycloneDxLicenses(pkg.license),
    hashes: pkg.hash ? [{ alg: 'SHA-256', content: pkg.hash }] : []
  }));

  const component = { type: 'container', name: name || 'UNKNOWN' };
  if (version) component.version = version;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: 'Vigilante',
          name: 'vigilante-supplychain-engine',
          version: '1.0.0'
        }
      ],
      component
    },
    components
  };
}

/**
 * Generate a standard SPDX v2.3 JSON Software Bill of Materials (SBOM)
 * @param {Array<Object>} packageManifests
 * @param {Object} [metadata={}] { imageName|componentName|documentName, imageTag|version }
 * @returns {Object} SPDX v2.3 SBOM JSON structure
 */
export function generateSpdxSbom(packageManifests = [], metadata = {}) {
  const packages = validateManifests(packageManifests);
  const { name, version } = resolveMetadata(metadata);
  const docName = name || 'UNKNOWN';
  // B-61: SPDXID for the document is exactly SPDXRef-DOCUMENT; the
  // namespace carries a sanitized name; package ids are index-based so
  // they are always spec-valid ([A-Za-z0-9.-]) and collision-free.
  const namespaceName = encodeURIComponent(docName);
  const docNamespace = `http://spdx.org/spdxdocs/${namespaceName}-${crypto.randomUUID()}`;

  const spdxPackages = packages.map((pkg, idx) => ({
    SPDXID: `SPDXRef-Package-${idx + 1}`,
    name: pkg.name,
    versionInfo: pkg.version,
    licenseConcluded: pkg.license || 'NOASSERTION',
    downloadLocation: 'NOASSERTION',
    checksums: pkg.hash ? [{ algorithm: 'SHA256', checksumValue: pkg.hash }] : []
  }));

  const doc = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: docName,
    documentNamespace: docNamespace,
    creationInfo: {
      creators: ['Tool: Vigilante-1.0.0'],
      created: new Date().toISOString()
    },
    packages: spdxPackages
  };
  if (version) doc.versionInfo = version;
  return doc;
}

/**
 * Verify container image Cosign digital signature using public key or verification payload
 * @param {string} imageDigest e.g. 'sha256:4f5a...'
 * @param {Object} signaturePayload { payload, signature }
 * @param {string} publicKeyPem Public Key in PEM format
 * @returns {{ verified: boolean, identity: string|null, issuer: string|null, timestamp: string|null, trust: string, error?: string }}
 *
 * B-35: the claim type and identity are checked; issuer/timestamp are
 * reported only when the claim actually carries them (null otherwise,
 * never fabricated). The docker-reference is the signer *identity*, not
 * an issuer, and is returned as `identity`. Ed25519/Ed448 keys verify
 * via crypto.verify(null, ...). The key is caller-supplied and unpinned:
 * `verified:true` proves self-consistency with that key, not trust in a
 * pinned signer — see `trust`.
 */
export function verifyCosignSignature(imageDigest, signaturePayload = {}, publicKeyPem = '') {
  const fail = (error) => ({
    verified: false, identity: null, issuer: null, timestamp: null,
    trust: 'caller-supplied-key-unpinned', error
  });
  try {
    const payloadObj = signaturePayload && typeof signaturePayload === 'object' ? signaturePayload : {};
    const rawPayload = typeof payloadObj.payload === 'string' ? payloadObj.payload : '';
    const rawSignature = typeof payloadObj.signature === 'string' ? payloadObj.signature : '';

    if (!rawPayload || !rawSignature) {
      return fail('Missing signature payload or signature block');
    }
    if (!asNonEmptyString(imageDigest)) {
      return fail('An image digest is required to verify a cosign claim against');
    }

    const decoded = Buffer.from(rawPayload, 'base64').toString('utf8');
    const claim = JSON.parse(decoded);
    const critical = claim && typeof claim === 'object' ? (claim.critical || {}) : {};
    const identity = critical.identity || {};
    const imagePayload = critical.image || {};

    if (critical.type !== 'cosign container image signature') {
      return fail(`Cosign claim type is not 'cosign container image signature' (got ${JSON.stringify(critical.type ?? null)}); refusing to verify a non-cosign claim`);
    }
    const dockerReference = asNonEmptyString(identity['docker-reference']);
    if (!dockerReference) {
      return fail('Cosign claim identity is missing docker-reference; an anonymous claim cannot verify any image');
    }

    // Fail closed: a claim that does not name the image digest proves
    // nothing about this image, and a signature that is never checked
    // against a caller-supplied key is not a verification.
    const claimDigest = imagePayload['docker-manifest-digest'] || '';
    if (!claimDigest) {
      return fail('Cosign claim is missing docker-manifest-digest: an unsigned-digest claim cannot verify any image');
    }
    if (claimDigest !== imageDigest) {
      return fail(`Digest mismatch: expected ${imageDigest}, found ${claimDigest}`);
    }

    if (!publicKeyPem) {
      return fail('A public key is required to verify the cosign signature');
    }

    const keyObject = crypto.createPublicKey(publicKeyPem);
    const signatureBytes = Buffer.from(rawSignature, 'base64');
    let isValid;
    if (keyObject.asymmetricKeyType === 'ed25519' || keyObject.asymmetricKeyType === 'ed448') {
      isValid = crypto.verify(null, Buffer.from(rawPayload, 'utf8'), keyObject, signatureBytes);
    } else {
      const verifier = crypto.createVerify('SHA256');
      verifier.update(rawPayload);
      verifier.end();
      isValid = verifier.verify(keyObject, signatureBytes);
    }
    if (!isValid) {
      return fail('Cryptographic signature verification failed');
    }

    const optional = claim.optional && typeof claim.optional === 'object' ? claim.optional : {};
    return {
      verified: true,
      identity: dockerReference,
      issuer: asNonEmptyString(optional.issuer),
      timestamp: asNonEmptyString(optional.timestamp),
      trust: 'caller-supplied-key-unpinned'
    };
  } catch (err) {
    return fail(err.message);
  }
}

// --- Policy evaluation (B-8: fail closed) ---

const LICENSE_NAME_ALIASES = new Map([
  ['GNU GENERAL PUBLIC LICENSE V3.0', 'GPL-3.0'],
  ['GNU GENERAL PUBLIC LICENSE V3', 'GPL-3.0'],
  ['GNU GENERAL PUBLIC LICENSE VERSION 3', 'GPL-3.0'],
  ['GPLV3', 'GPL-3.0'],
  ['GPL V3', 'GPL-3.0'],
  ['GNU GENERAL PUBLIC LICENSE V2.0', 'GPL-2.0'],
  ['GNU GENERAL PUBLIC LICENSE V2', 'GPL-2.0'],
  ['GPLV2', 'GPL-2.0'],
  ['GNU AFFERO GENERAL PUBLIC LICENSE V3.0', 'AGPL-3.0'],
  ['GNU AFFERO GENERAL PUBLIC LICENSE V3', 'AGPL-3.0'],
  ['AGPLV3', 'AGPL-3.0'],
  ['GNU LESSER GENERAL PUBLIC LICENSE V3.0', 'LGPL-3.0'],
  ['GNU LESSER GENERAL PUBLIC LICENSE V2.1', 'LGPL-2.1'],
  ['APACHE LICENSE 2.0', 'APACHE-2.0'],
  ['APACHE LICENSE, VERSION 2.0', 'APACHE-2.0'],
  ['APACHE 2.0', 'APACHE-2.0'],
  ['MIT LICENSE', 'MIT'],
  ['BSD 3-CLAUSE', 'BSD-3-Clause'.toUpperCase()],
  ['BSD 2-CLAUSE', 'BSD-2-Clause'.toUpperCase()]
]);

/**
 * Normalize a license id/name/expression token for comparison:
 * uppercase, alias common names, strip -only/-or-later and trailing '+'.
 */
function normalizeLicenseToken(token) {
  let t = String(token).trim().toUpperCase().replace(/\s+/g, ' ');
  if (LICENSE_NAME_ALIASES.has(t)) t = LICENSE_NAME_ALIASES.get(t);
  t = t.replace(/-(ONLY|OR-LATER)$/, '').replace(/\+$/, '');
  return t;
}

/**
 * Extract every license token from an SPDX expression or single id/name.
 * Operators AND/OR are separators; the token after WITH is an exception
 * name, not a license, and is skipped.
 */
function licenseTokensFromExpression(expr) {
  const raw = String(expr).trim();
  if (!raw) return [];
  const upper = raw.toUpperCase();
  if (LICENSE_NAME_ALIASES.has(upper)) return [normalizeLicenseToken(raw)];
  if (!/\b(AND|OR|WITH)\b/.test(upper) && !raw.includes('(')) {
    return [normalizeLicenseToken(raw)];
  }
  const tokens = [];
  const parts = raw.replace(/[()]/g, ' ').split(/\s+/).filter(Boolean);
  let skipNext = false;
  for (const part of parts) {
    const up = part.toUpperCase();
    if (skipNext) { skipNext = false; continue; }
    if (up === 'WITH') { skipNext = true; continue; }
    if (up === 'AND' || up === 'OR') continue;
    tokens.push(normalizeLicenseToken(part));
  }
  return tokens;
}

/** All license tokens declared on one component/package, every position. */
function componentLicenseTokens(item) {
  const tokens = [];
  const pushExpr = (expr) => { if (expr) tokens.push(...licenseTokensFromExpression(expr)); };
  if (Array.isArray(item.licenses)) {
    for (const entry of item.licenses) {
      if (typeof entry === 'string') pushExpr(entry);
      else if (entry && typeof entry === 'object') {
        if (entry.expression) pushExpr(entry.expression);
        const lic = entry.license;
        if (lic && typeof lic === 'object') {
          pushExpr(lic.id);
          pushExpr(lic.name);
        }
      }
    }
  }
  pushExpr(item.licenseConcluded);
  pushExpr(item.licenseDeclared);
  if (Array.isArray(item.licenseInfoFromFiles)) {
    for (const expr of item.licenseInfoFromFiles) pushExpr(expr);
  }
  if (typeof item.license === 'string') pushExpr(item.license);
  return [...new Set(tokens)];
}

function vulnerabilitySeverity(vuln) {
  if (!vuln || typeof vuln !== 'object') return 'unknown';
  const direct = asNonEmptyString(vuln.severity);
  if (direct) return direct.toLowerCase();
  if (Array.isArray(vuln.ratings)) {
    let worst = 'unknown';
    const rank = { unknown: 0, none: 1, low: 2, medium: 3, high: 4, critical: 5 };
    for (const rating of vuln.ratings) {
      const sev = rating && asNonEmptyString(rating.severity);
      if (sev && (rank[sev.toLowerCase()] ?? 0) > rank[worst]) worst = sev.toLowerCase();
      const score = rating && typeof rating.score === 'number' ? rating.score : null;
      if (score !== null && score >= 9 && rank.critical > rank[worst]) worst = 'critical';
      else if (score !== null && score >= 7 && rank.high > rank[worst]) worst = 'high';
    }
    return worst;
  }
  const cvss = typeof vuln.cvssScore === 'number' ? vuln.cvssScore
    : (typeof vuln.score === 'number' ? vuln.score : null);
  if (cvss !== null) return cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';
  return 'unknown';
}

/**
 * Evaluate Software Bill of Materials (SBOM) against supply chain admission policies.
 * Fails closed (B-8): an empty or unrecognized SBOM is UNKNOWN and does
 * not pass; vulnerabilities are counted against the caps; every license
 * (all positions, SPDX expressions, name fields, -only/-or-later forms)
 * is checked. No arbitrary score is presented (B-61): `score` is null.
 * @param {Object} sbom CycloneDX or SPDX JSON document
 * @param {Object} [policyRules={}] { bannedLicenses, maxCriticalVulnerabilities, maxHighVulnerabilities }
 * @returns {{ passed: boolean, status: string, score: null, violations: Array<Object>, summary: Object }}
 */
export function evaluateSupplyChainPolicy(sbom, policyRules = {}) {
  const rules = policyRules && typeof policyRules === 'object' ? policyRules : {};
  const violations = [];

  const bannedRaw = Array.isArray(rules.bannedLicenses) ? rules.bannedLicenses : ['GPL-3.0', 'AGPL-3.0'];
  const bannedLicenses = new Set(bannedRaw.flatMap(l => licenseTokensFromExpression(String(l))));

  const cap = (value, fallback) => {
    if (value === undefined) return fallback;
    if (Number.isInteger(value) && value >= 0) return value;
    return null; // invalid cap: fail closed below
  };
  const maxCritical = cap(rules.maxCriticalVulnerabilities, 0);
  const maxHigh = cap(rules.maxHighVulnerabilities, null);
  if (maxCritical === null || (rules.maxHighVulnerabilities !== undefined && maxHigh === null)) {
    violations.push({
      type: 'INVALID_POLICY',
      severity: 'HIGH',
      package: null,
      details: 'Vulnerability caps must be non-negative integers; refusing to evaluate against an invalid policy'
    });
  }

  const isObject = sbom && typeof sbom === 'object' && !Array.isArray(sbom);
  const hasComponents = isObject && Array.isArray(sbom.components);
  const hasPackages = isObject && Array.isArray(sbom.packages);
  const items = hasComponents ? sbom.components : (hasPackages ? sbom.packages : null);

  if (!items || items.length === 0) {
    violations.push({
      type: 'EMPTY_OR_UNRECOGNIZED_SBOM',
      severity: 'HIGH',
      package: null,
      details: 'SBOM has no components/packages to assess; admission cannot pass on no data'
    });
    logger.info('SUPPLYCHAIN', 'Evaluated empty/unrecognized SBOM. Policy Passed: false (status: UNKNOWN)');
    return {
      passed: false,
      status: 'UNKNOWN',
      score: null,
      violations,
      summary: { componentsAssessed: 0, criticalVulnerabilities: 0, highVulnerabilities: 0, unknownSeverityVulnerabilities: 0 }
    };
  }

  for (const item of items) {
    const pkg = item && typeof item === 'object' ? item : {};
    const pkgName = asNonEmptyString(pkg.name) || 'UNKNOWN';
    const version = asNonEmptyString(pkg.version) || asNonEmptyString(pkg.versionInfo);

    // 1. Every declared license, every position/expression/name.
    const tokens = componentLicenseTokens(pkg);
    const realTokens = tokens.filter(t => t !== 'NOASSERTION' && t !== 'NONE');
    if (realTokens.length === 0) {
      violations.push({
        type: 'MISSING_LICENSE',
        severity: 'MEDIUM',
        package: pkgName,
        details: 'Package declares no license (or NOASSERTION); license compliance cannot be assessed'
      });
    }
    for (const token of realTokens) {
      if (bannedLicenses.has(token)) {
        violations.push({
          type: 'BANNED_LICENSE',
          severity: 'HIGH',
          package: pkgName,
          details: `Package utilizes banned open-source license: ${token}`
        });
      }
    }

    // 2. Missing version pinning.
    if (!version || version.toLowerCase() === 'latest') {
      violations.push({
        type: 'UNPINNED_DEPENDENCY',
        severity: 'MEDIUM',
        package: pkgName,
        details: 'Package version is unpinned or defaults to latest'
      });
    }
  }

  // 3. Vulnerabilities counted against the caps (B-8: previously unread).
  const vulns = Array.isArray(sbom.vulnerabilities) ? sbom.vulnerabilities : [];
  let criticalCount = 0;
  let highCount = 0;
  let unknownSeverityCount = 0;
  for (const vuln of vulns) {
    const sev = vulnerabilitySeverity(vuln);
    if (sev === 'critical') criticalCount += 1;
    else if (sev === 'high') highCount += 1;
    else if (sev === 'unknown') unknownSeverityCount += 1;
  }
  if (maxCritical !== null && criticalCount > maxCritical) {
    violations.push({
      type: 'CRITICAL_VULNERABILITIES_EXCEEDED',
      severity: 'CRITICAL',
      package: null,
      details: `SBOM carries ${criticalCount} critical vulnerabilit${criticalCount === 1 ? 'y' : 'ies'}, exceeding the policy cap of ${maxCritical}`
    });
  }
  if (maxHigh !== null && highCount > maxHigh) {
    violations.push({
      type: 'HIGH_VULNERABILITIES_EXCEEDED',
      severity: 'HIGH',
      package: null,
      details: `SBOM carries ${highCount} high-severity vulnerabilities, exceeding the policy cap of ${maxHigh}`
    });
  }
  if (unknownSeverityCount > 0) {
    violations.push({
      type: 'UNKNOWN_SEVERITY_VULNERABILITY',
      severity: 'MEDIUM',
      package: null,
      details: `SBOM carries ${unknownSeverityCount} vulnerabilit${unknownSeverityCount === 1 ? 'y' : 'ies'} with no severity rating; cannot confirm they are below the critical cap`
    });
  }

  const passed = violations.length === 0;
  const status = passed ? 'PASSED' : 'FAILED';
  logger.info('SUPPLYCHAIN', `Evaluated SBOM (${items.length} components, ${criticalCount} critical vulns). Policy Passed: ${passed} (status: ${status})`);

  return {
    passed,
    status,
    score: null,
    violations,
    summary: {
      componentsAssessed: items.length,
      criticalVulnerabilities: criticalCount,
      highVulnerabilities: highCount,
      unknownSeverityVulnerabilities: unknownSeverityCount
    }
  };
}
