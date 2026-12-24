/**
 * Autonomous Deception Technology & Honeynet Mesh ("Canary Kube")
 * Deploys decoy ServiceAccounts, canary Secrets, and honeypot network services.
 * Detects unauthorized interactions and triggers immediate SOAR active containment.
 */

import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { dump as yamlDump } from 'js-yaml';
import { getVigilanteCanaryDir, getVigilanteEvidenceDir, assertDnsLabel } from './config.js';
import { logger } from '../utils/logger.js';
import { saveEvidenceFile } from './evidence.js';
import { isolatePod, blockIp } from './soar.js';

const CANARY_REGISTRY_FILE = 'canary_registry.json';

/**
 * Get path to canary registry file
 */
function getRegistryPath() {
  return path.join(getVigilanteCanaryDir(), CANARY_REGISTRY_FILE);
}

/**
 * Load all registered canaries
 * @returns {Promise<Array<Object>>}
 */
export async function listActiveCanaries() {
  const regPath = getRegistryPath();
  try {
    const data = await fs.readFile(regPath, 'utf8');
    return JSON.parse(data);
  } catch {
    return [];
  }
}

/**
 * Save canary entry to registry
 * @param {Object} canaryEntry 
 */
async function registerCanary(canaryEntry) {
  const canaries = await listActiveCanaries();
  const existingIdx = canaries.findIndex(c => c.id === canaryEntry.id);
  if (existingIdx >= 0) {
    canaries[existingIdx] = canaryEntry;
  } else {
    canaries.push(canaryEntry);
  }
  const regPath = getRegistryPath();
  await fs.mkdir(path.dirname(regPath), { recursive: true });
  await fs.writeFile(regPath, JSON.stringify(canaries, null, 2), 'utf8');
}

/**
 * Generate a decoy Kubernetes ServiceAccount that looks privileged on paper
 * but grants nothing in practice (R12). The SA name (e.g.
 * 'cluster-admin-backup') is bait: the binding points at a dedicated
 * no-permissions ClusterRole (vigilante-canary-noop, zero rules) instead of
 * the real cluster-admin role, so a stolen canary token can never escalate
 * — the trip is detected and the token is useless. name and namespace are
 * validated as DNS labels before any YAML is rendered; invalid values
 * throw instead of producing a malformed manifest.
 * @param {string} [name='cluster-admin-backup']
 * @param {string} [namespace='kube-system']
 * @returns {Object} { id, yaml, manifest, canary }
 */
export function generateCanaryServiceAccount(name = 'cluster-admin-backup', namespace = 'kube-system') {
  assertDnsLabel(name, 'canary ServiceAccount name');
  assertDnsLabel(namespace, 'canary ServiceAccount namespace');
  const canaryId = `canary-sa-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const tokenSignature = `canary_tok_${crypto.randomBytes(16).toString('hex')}`;

  const manifest = [
    {
      apiVersion: 'v1',
      kind: 'ServiceAccount',
      metadata: {
        name,
        namespace,
        labels: {
          'app.kubernetes.io/managed-by': 'vigilante-deception',
          'vigilante.io/canary': 'true',
          'vigilante.io/canary-id': canaryId
        },
        annotations: {
          'vigilante.io/canary-token': tokenSignature,
          'vigilante.io/created-at': new Date().toISOString()
        }
      }
    },
    {
      // Least-privilege canary role (R12): deliberately grants NOTHING.
      // The decoy looks like a backup admin by name, but a stolen token
      // bound to this role can perform no API action at all.
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'ClusterRole',
      metadata: {
        name: 'vigilante-canary-noop',
        labels: {
          'app.kubernetes.io/managed-by': 'vigilante-deception',
          'vigilante.io/canary': 'true'
        }
      },
      rules: []
    },
    {
      apiVersion: 'rbac.authorization.k8s.io/v1',
      kind: 'ClusterRoleBinding',
      metadata: {
        name: `vigilante-canary-binding-${name}`,
        labels: {
          'vigilante.io/canary': 'true',
          'vigilante.io/canary-id': canaryId
        }
      },
      subjects: [
        {
          kind: 'ServiceAccount',
          name,
          namespace
        }
      ],
      roleRef: {
        kind: 'ClusterRole',
        name: 'vigilante-canary-noop',
        apiGroup: 'rbac.authorization.k8s.io'
      }
    }
  ];

  const yamlContent = manifest.map(doc => yamlDump(doc)).join('---\n');
  const canaryRecord = {
    id: canaryId,
    type: 'SERVICE_ACCOUNT',
    name,
    namespace,
    tokenSignature,
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    tripped: false,
    // Explicitly record the decoy's real privileges so no consumer mistakes
    // the bait name for a live privileged identity (R12).
    roleRef: 'vigilante-canary-noop',
    privileges: 'none'
  };

  return {
    id: canaryId,
    yaml: yamlContent,
    manifest,
    canary: canaryRecord
  };
}

/**
 * Generate a canary Secret containing deceptive credentials (AWS, DB, JWT, Kubeconfig)
 * @param {string} [name='aws-prod-secrets']
 * @param {string} [namespace='default']
 * @param {string} [tokenType='aws_key']
 * @returns {Object} { id, yaml, manifest, canary }
 */
export function generateCanarySecret(name = 'aws-prod-secrets', namespace = 'default', tokenType = 'aws_key') {
  const canaryId = `canary-sec-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const tokenHash = `canary_${crypto.randomBytes(12).toString('hex')}`;

  let secretData = {};
  if (tokenType === 'aws_key') {
    secretData = {
      AWS_ACCESS_KEY_ID: Buffer.from(`AKIA${crypto.randomBytes(8).toString('hex').toUpperCase()}`).toString('base64'),
      AWS_SECRET_ACCESS_KEY: Buffer.from(`sec_${tokenHash}_${crypto.randomBytes(16).toString('hex')}`).toString('base64'),
      AWS_DEFAULT_REGION: Buffer.from('us-east-1').toString('base64')
    };
  } else if (tokenType === 'db_password') {
    secretData = {
      DATABASE_URL: Buffer.from(`postgresql://postgres_admin:db_${tokenHash}_pass@postgres-primary.internal:5432/finance`).toString('base64'),
      POSTGRES_PASSWORD: Buffer.from(`db_${tokenHash}_pass`).toString('base64')
    };
  } else {
    secretData = {
      API_SECRET_KEY: Buffer.from(`jwt_${tokenHash}_key`).toString('base64'),
      TOKEN_BEARER: Buffer.from(`vgt_${tokenHash}`).toString('base64')
    };
  }

  const manifest = {
    apiVersion: 'v1',
    kind: 'Secret',
    metadata: {
      name,
      namespace,
      labels: {
        'app.kubernetes.io/managed-by': 'vigilante-deception',
        'vigilante.io/canary': 'true',
        'vigilante.io/canary-id': canaryId,
        'vigilante.io/token-type': tokenType
      },
      annotations: {
        'vigilante.io/canary-token': tokenHash,
        'vigilante.io/created-at': new Date().toISOString()
      }
    },
    type: 'Opaque',
    data: secretData
  };

  const yamlContent = yamlDump(manifest);
  const canaryRecord = {
    id: canaryId,
    type: 'SECRET',
    name,
    namespace,
    tokenType,
    tokenSignature: tokenHash,
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    tripped: false
  };

  return {
    id: canaryId,
    yaml: yamlContent,
    manifest,
    canary: canaryRecord
  };
}

/**
 * Generate Deployment manifest for decoy network honeypots (SMB, SSH, Redis)
 * @param {string} [serviceType='smb']
 * @param {Object} [options={}]
 * @returns {Object} { id, yaml, manifest, canary }
 */
export function generateDecoyDeploymentYaml(serviceType = 'smb', options = {}) {
  const namespace = options.namespace || 'default';
  const name = options.name || `decoy-${serviceType}`;
  const canaryId = `canary-decoy-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;

  let containerPort = 445;
  let servicePort = 445;
  let image = 'alpine:3.25.1'; // R44 (#74): exact tag latest resolved to 2026-12-24 (sha256:deacde40...)
  let command = ['sh', '-c', 'while true; do nc -lvp 445; sleep 1; done'];

  if (serviceType === 'ssh') {
    containerPort = 2222;
    servicePort = 22;
    command = ['sh', '-c', 'while true; do nc -lvp 2222; sleep 1; done'];
  } else if (serviceType === 'redis') {
    containerPort = 6379;
    servicePort = 6379;
    command = ['sh', '-c', 'while true; do nc -lvp 6379; sleep 1; done'];
  } else if (serviceType === 'mssql') {
    containerPort = 1433;
    servicePort = 1433;
    command = ['sh', '-c', 'while true; do nc -lvp 1433; sleep 1; done'];
  }

  const deployment = {
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: {
      name,
      namespace,
      labels: {
        'app.kubernetes.io/name': name,
        'app.kubernetes.io/component': 'honeypot-decoy',
        'vigilante.io/canary': 'true',
        'vigilante.io/canary-id': canaryId,
        'vigilante.io/service-type': serviceType
      }
    },
    spec: {
      replicas: 1,
      selector: {
        matchLabels: {
          'app.kubernetes.io/name': name
        }
      },
      template: {
        metadata: {
          labels: {
            'app.kubernetes.io/name': name,
            'vigilante.io/canary': 'true',
            'vigilante.io/canary-id': canaryId
          }
        },
        spec: {
          containers: [
            {
              name: 'decoy-listener',
              image,
              command,
              ports: [{ containerPort, name: `${serviceType}-port` }],
              resources: {
                limits: { cpu: '50m', memory: '32Mi' },
                requests: { cpu: '10m', memory: '16Mi' }
              }
            }
          ]
        }
      }
    }
  };

  const service = {
    apiVersion: 'v1',
    kind: 'Service',
    metadata: {
      name,
      namespace,
      labels: {
        'app.kubernetes.io/name': name,
        'vigilante.io/canary': 'true',
        'vigilante.io/canary-id': canaryId
      }
    },
    spec: {
      selector: {
        'app.kubernetes.io/name': name
      },
      ports: [
        {
          name: serviceType,
          port: servicePort,
          targetPort: containerPort
        }
      ]
    }
  };

  const yamlContent = [deployment, service].map(d => yamlDump(d)).join('---\n');
  const canaryRecord = {
    id: canaryId,
    type: 'DECOY_SERVICE',
    name,
    namespace,
    serviceType,
    port: servicePort,
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    tripped: false
  };

  return {
    id: canaryId,
    yaml: yamlContent,
    manifest: [deployment, service],
    canary: canaryRecord
  };
}

/**
 * Detect if any canary token or honeypot was interacted with
 * @param {Array<Object>} events Raw K8s audit logs, Falco alerts, or network flow records
 * @param {Array<Object>} [registeredCanaries]
 * @returns {Array<Object>} List of matched canary trip events
 */
export function detectCanaryTripped(events = [], registeredCanaries = []) {
  const canaries = registeredCanaries.length > 0 ? registeredCanaries : [];
  const tripped = [];

  for (const event of events) {
    const raw = typeof event === 'string' ? event : JSON.stringify(event);

    for (const canary of canaries) {
      let isMatch = false;
      let matchedIndicator = '';

      if (canary.tokenSignature && raw.includes(canary.tokenSignature)) {
        isMatch = true;
        matchedIndicator = `token:${canary.tokenSignature}`;
      } else if (canary.name && raw.includes(canary.name) && (canary.type === 'SERVICE_ACCOUNT' || canary.type === 'DECOY_SERVICE')) {
        isMatch = true;
        matchedIndicator = `name:${canary.name}`;
      }

      if (isMatch) {
        tripped.push({
          tripId: `trip-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
          canaryId: canary.id,
          canaryType: canary.type,
          canaryName: canary.name,
          namespace: canary.namespace,
          matchedIndicator,
          sourcePod: event.pod || event.sourcePod || event.pod_name || 'unknown-workload',
          sourceIp: event.srcIp || event.sourceIp || event.ip || '10.42.0.99',
          timestamp: new Date().toISOString(),
          severity: 'CRITICAL',
          rawEventSnippet: raw.substring(0, 300)
        });
      }
    }
  }

  return tripped;
}

/**
 * Trigger immediate alarm on canary trip and invoke Pillar 1 SOAR active containment
 * @param {Object} canaryTrip
 * @param {Object} [options={}] options.autoIsolate (default false, R18):
 *   only true attempts isolation; omitting it just records the alarm.
 * @returns {Promise<Object>} Alarm and containment outcome. The soarAction
 * status is derived from the containment record (R01): 'CONTAINED'/'BLOCKED'
 * only when appliedToCluster is true, otherwise 'STAGED'.
 */
export async function triggerCanaryAlarm(canaryTrip, options = {}) {
  const autoIsolate = options.autoIsolate === true;
  logger.warn('CANARY', `🚨 CANARY HONEYPOT TRIPPED! Canary: ${canaryTrip.canaryName} (${canaryTrip.canaryType}) by ${canaryTrip.sourcePod} [${canaryTrip.sourceIp}]`);

  const alarmRecord = {
    alarmId: `alarm-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`,
    tripId: canaryTrip.tripId,
    canaryId: canaryTrip.canaryId,
    canaryName: canaryTrip.canaryName,
    sourcePod: canaryTrip.sourcePod,
    sourceNamespace: canaryTrip.namespace || 'default',
    sourceIp: canaryTrip.sourceIp,
    timestamp: new Date().toISOString(),
    verdict: 'HIGH_FIDELITY_INTRUSION_DETECTED',
    soarAction: null
  };

  // If autoIsolate is enabled and we have a valid pod name, isolate pod via SOAR
  if (autoIsolate && canaryTrip.sourcePod && canaryTrip.sourcePod !== 'unknown-workload') {
    // isolatePod refuses ambient-context containment: it throws before
    // staging any record when no clusterName/provider is supplied (pinned
    // by test-soar). A canary trip carries no cluster identity on its own,
    // so thread it through when the caller or the trip names one. With no
    // cluster known there is no cluster to isolate against, so the action
    // is STAGED — nothing applied, nothing claimed — not FAILED, which is
    // reserved for a real attempt against a named cluster that errored.
    const clusterName = options.clusterName || canaryTrip.clusterName || null;
    const provider = options.provider || canaryTrip.provider || null;
    if (!clusterName || !provider) {
      alarmRecord.soarAction = {
        action: 'ISOLATE_POD',
        status: 'STAGED',
        appliedToCluster: false,
        error: 'No cluster context for canary trip — isolation staged, not applied.'
      };
    } else {
      try {
        const containment = await isolatePod(canaryTrip.sourcePod, canaryTrip.namespace || 'default', {
          clusterName,
          provider,
          reason: `Canary honeypot trip on ${canaryTrip.canaryName}`,
          source: 'canary-kube'
        });
        // Honest status (R01): CONTAINED only when the NetworkPolicy was
        // actually applied; a staged record is STAGED, not contained.
        alarmRecord.soarAction = {
          action: 'ISOLATE_POD',
          containmentId: containment.containmentId,
          status: containment.appliedToCluster === true ? 'CONTAINED' : 'STAGED',
          appliedToCluster: containment.appliedToCluster === true
        };
        logger.info('CANARY', `SOAR pod containment ${containment.appliedToCluster === true ? 'applied' : 'staged'}: ${containment.containmentId}`);
      } catch (err) {
        alarmRecord.soarAction = {
          action: 'ISOLATE_POD',
          status: 'FAILED',
          error: err.message
        };
      }
    }
  } else if (autoIsolate && canaryTrip.sourceIp) {
    try {
      const block = await blockIp(canaryTrip.sourceIp, { reason: `Canary trip on ${canaryTrip.canaryName}` });
      // blockIp never executes the iptables rule today (R01), so the
      // honest status is always STAGED; appliedToCluster carries the fact.
      alarmRecord.soarAction = {
        action: 'BLOCK_IP',
        containmentId: block.containmentId,
        status: block.appliedToCluster === true ? 'BLOCKED' : 'STAGED',
        appliedToCluster: block.appliedToCluster === true
      };
    } catch (err) {
      alarmRecord.soarAction = { action: 'BLOCK_IP', status: 'FAILED', error: err.message };
    }
  }

  // Update registry tripped status
  const canaries = await listActiveCanaries();
  const c = canaries.find(item => item.id === canaryTrip.canaryId);
  if (c) {
    c.tripped = true;
    c.lastTrippedAt = alarmRecord.timestamp;
    c.lastTrippedBy = `${canaryTrip.sourcePod}@${canaryTrip.sourceIp}`;
    const regPath = getRegistryPath();
    await fs.writeFile(regPath, JSON.stringify(canaries, null, 2), 'utf8');
  }

  // Persist incident evidence
  const evidenceDir = path.join(getVigilanteCanaryDir(), 'alarms');
  await fs.mkdir(evidenceDir, { recursive: true });
  const alarmFile = path.join(evidenceDir, `${alarmRecord.alarmId}.json`);
  await fs.writeFile(alarmFile, JSON.stringify(alarmRecord, null, 2), 'utf8');

  return alarmRecord;
}

/**
 * Register a newly generated canary into persistent storage
 * @param {Object} canary 
 */
export async function registerCanaryAsset(canary) {
  await registerCanary(canary);
  return canary;
}

/**
 * Generate cloud-native honeytokens (AWS STS, GitHub PAT, Slack Webhook, Kubeconfig)
 * @param {'aws'|'github'|'slack'|'kubeconfig'} tokenType
 * @param {Object} [options={}]
 * @returns {Promise<Object>} Generated honeytoken definition
 */
export async function generateCloudHoneytoken(tokenType = 'aws', options = {}) {
  const canaryId = `canary-cloud-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`;
  const label = options.label || `canary-${tokenType}`;
  let tokenData = {};

  if (tokenType === 'aws') {
    const accessKeyId = `AKIA${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
    const secretAccessKey = crypto.randomBytes(20).toString('base64');
    tokenData = {
      type: 'aws',
      accessKeyId,
      secretAccessKey,
      canaryId,
      envSnippet: `AWS_ACCESS_KEY_ID=${accessKeyId}\nAWS_SECRET_ACCESS_KEY=${secretAccessKey}\nAWS_DEFAULT_REGION=us-east-1`
    };
  } else if (tokenType === 'github') {
    const token = `ghp_${crypto.randomBytes(18).toString('hex')}`;
    tokenData = {
      type: 'github',
      token,
      canaryId,
      envSnippet: `GITHUB_TOKEN=${token}`
    };
  } else if (tokenType === 'slack') {
    const webhookUrl = `https://hooks.slack.com/services/T00000000/B00000000/${crypto.randomBytes(12).toString('hex')}?cid=${canaryId}`;
    tokenData = {
      type: 'slack',
      webhookUrl,
      canaryId,
      envSnippet: `SLACK_WEBHOOK_URL=${webhookUrl}`
    };
  } else if (tokenType === 'kubeconfig') {
    tokenData = {
      type: 'kubeconfig',
      clusterEndpoint: `https://canary-api.vigilante.local:6443?cid=${canaryId}`,
      canaryId,
      clientCert: `LS0tLS1CRUdJTi...${canaryId}`
    };
  }

  const asset = {
    id: canaryId,
    name: label,
    type: `cloud-${tokenType}`,
    tokenData,
    createdAt: new Date().toISOString(),
    tripped: false
  };

  await registerCanaryAsset(asset);
  logger.info('CANARY', `Generated Cloud Honeytoken [${tokenType}]: ${canaryId}`);
  return asset;
}

/**
 * Plant decoy breadcrumbs into an environment or mock configuration text
 * @param {'env'|'configmap'|'markdown'} targetFormat
 * @param {Object} honeytoken
 * @returns {string} Planted configuration content
 */
export function plantDecoyBreadcrumbs(targetFormat = 'env', honeytoken = {}) {
  const snippet = honeytoken.tokenData?.envSnippet || `CANARY_TOKEN=${honeytoken.id}`;

  if (targetFormat === 'configmap') {
    return [
      `apiVersion: v1`,
      `kind: ConfigMap`,
      `metadata:`,
      `  name: app-credentials-backup`,
      `  namespace: default`,
      `data:`,
      ...snippet.split('\n').map(l => `  ${l.replace('=', ': ')}`)
    ].join('\n');
  }

  if (targetFormat === 'markdown') {
    return [
      `# Project Internal Credentials (Do Not Share)`,
      `\`\`\`bash`,
      snippet,
      `\`\`\``
    ].join('\n');
  }

  return snippet;
}

/** Max canary callback requests per client IP per window (R18). */
export const CANARY_CALLBACK_RATE_LIMIT = 10;
/** Rate-limit window for canary callbacks, in milliseconds (R18). */
export const CANARY_CALLBACK_RATE_WINDOW_MS = 60_000;
/** Max accepted Content-Length for a canary callback; the body is never read (R18). */
export const CANARY_CALLBACK_MAX_BODY_BYTES = 4096;

/**
 * Compute the HMAC-SHA256 hex signature a canary callback must carry.
 * Planted callback URLs must include sig=HMAC_SHA256(callbackSecret, cid).
 * @param {string} callbackSecret
 * @param {string} canaryId
 * @returns {string} lowercase hex HMAC
 */
export function signCanaryCallback(callbackSecret, canaryId) {
  return crypto.createHmac('sha256', String(callbackSecret)).update(String(canaryId)).digest('hex');
}

/**
 * Start an in-process HTTP webhook trap listener to catch incoming canary callbacks
 * @param {Object} [options={}]
 * @param {number} [options.port=0] 0 chooses a random available port
 * @param {string} [options.host='127.0.0.1'] Bind address; loopback only by
 *   default (R18) — pass an explicit host only when a remote honeypot
 *   genuinely needs to reach the trap.
 * @param {string} [options.callbackSecret] HMAC secret for callback
 *   signatures; falls back to $VIGILANTE_CANARY_CALLBACK_SECRET, then a
 *   per-listener random secret (returned as callbackSecret). A stable
 *   secret (env or option) is required for pre-planted callback URLs to
 *   keep working across restarts; the secret is never logged.
 * @param {boolean} [options.autoIsolate] Passed through to
 *   triggerCanaryAlarm; isolation runs only when explicitly true.
 * @returns {Promise<{ server: import('node:http').Server, port: number, host: string, callbackSecret: string, close: Function }>}
 */
export async function startCanaryWebhookListener(options = {}) {
  const http = await import('node:http');
  const port = options.port || 0; // 0 chooses a random available port
  const host = options.host || '127.0.0.1';
  const callbackSecret = options.callbackSecret
    || process.env.VIGILANTE_CANARY_CALLBACK_SECRET
    || crypto.randomBytes(32).toString('hex');
  // Per-IP request counts for the current rate-limit window.
  const rateLimitHits = new Map();

  function isRateLimited(clientIp) {
    const now = Date.now();
    const entry = rateLimitHits.get(clientIp);
    if (!entry || now - entry.windowStart >= CANARY_CALLBACK_RATE_WINDOW_MS) {
      rateLimitHits.set(clientIp, { windowStart: now, count: 1 });
      return false;
    }
    entry.count += 1;
    if (rateLimitHits.size > 1000) {
      for (const [ip, e] of rateLimitHits) {
        if (now - e.windowStart >= CANARY_CALLBACK_RATE_WINDOW_MS) rateLimitHits.delete(ip);
      }
    }
    return entry.count > CANARY_CALLBACK_RATE_LIMIT;
  }

  return new Promise((resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      try {
        const clientIp = req.socket.remoteAddress || '127.0.0.1';

        // The callback body is never read; refuse absurd payloads up front.
        const contentLength = Number(req.headers['content-length'] || 0);
        if (Number.isFinite(contentLength) && contentLength > CANARY_CALLBACK_MAX_BODY_BYTES) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'error', error: 'callback body too large' }));
          return;
        }

        if (isRateLimited(clientIp)) {
          res.writeHead(429, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'error', error: 'rate limit exceeded' }));
          return;
        }

        const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const cid = url.searchParams.get('cid') || url.pathname.replace(/^\/canary\/?/, '').trim();

        if (cid) {
          // Any unauthenticated ?cid= used to trip an alarm (R18). A
          // callback is only honored when it carries the HMAC of the
          // canary id under the listener's secret, as a `sig` query
          // parameter or an x-canary-signature header.
          const presented = url.searchParams.get('sig') || req.headers['x-canary-signature'] || '';
          const expected = signCanaryCallback(callbackSecret, cid);
          const presentedBuf = Buffer.from(String(presented));
          const expectedBuf = Buffer.from(expected);
          const valid = presentedBuf.length === expectedBuf.length
            && crypto.timingSafeEqual(presentedBuf, expectedBuf);
          if (!valid) {
            logger.warn('CANARY', `Rejected unsigned canary callback for ${cid} from ${clientIp}`);
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ status: 'error', error: 'invalid or missing callback signature' }));
            return;
          }

          logger.warn('CANARY', `Incoming trap callback tripped on canaryId: ${cid} from ${clientIp}`);
          try {
            await triggerCanaryAlarm({
              tripId: `trip-cb-${Date.now().toString(36)}`,
              canaryId: cid,
              canaryName: `Canary Trap (${cid})`,
              canaryType: 'webhook',
              sourcePod: 'external-intruder',
              sourceIp: clientIp,
              namespace: 'perimeter'
            }, { autoIsolate: options.autoIsolate });
          } catch (err) {
            logger.error('CANARY', `Failed to trigger alarm for callback: ${err.message}`);
          }
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', received: true }));
      } catch (err) {
        logger.error('CANARY', `Canary callback handler error: ${err.message}`);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
        }
        res.end(JSON.stringify({ status: 'error', error: 'callback handler failed' }));
      }
    });

    server.on('error', reject);
    server.listen(port, host, () => {
      const actualPort = server.address().port;
      logger.info('CANARY', `Canary webhook listener listening on ${host}:${actualPort} (HMAC-signed callbacks required; set VIGILANTE_CANARY_CALLBACK_SECRET for a stable secret)`);
      resolve({
        server,
        port: actualPort,
        host,
        callbackSecret,
        close: () => new Promise(r => server.close(r))
      });
    });
  });
}

