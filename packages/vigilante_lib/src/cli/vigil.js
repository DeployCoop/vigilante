import { loadConfig } from '../engine/config.js';
import {
  bootstrapVigilSsoAndScim,
  getVigilLdapSyncStatus,
  syncLdapGroupToVigilSoc
} from '../engine/vigil-sync.js';

function readArgOption(args, flags, longName, shortName = null, fallback = undefined) {
  const camelName = longName.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
  if (flags && flags[camelName] !== undefined && flags[camelName] !== false && flags[camelName] !== '') {
    return flags[camelName];
  }
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === `--${longName}` || (shortName && token === `-${shortName}`)) {
      return args[i + 1];
    }
    if (token.startsWith(`--${longName}=`)) {
      return token.slice(`--${longName}=`.length);
    }
  }
  return fallback;
}

function readBoolOption(args, flags, longName) {
  const camelName = longName.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
  if (flags && Boolean(flags[camelName])) return true;
  return args.includes(`--${longName}`);
}

function resolveDefaultReleaseName(namespace, explicitRelease) {
  if (explicitRelease) return explicitRelease;
  if (namespace === 'vigil-local') return 'vigil-local';
  if (namespace === 'default' || namespace === 'vigil-soc') return 'vigil';
  return `${namespace}-vigil`;
}

function resolveDefaultIngressHost(namespace, domain) {
  if (namespace === 'vigil-local') return `vigil-local.${domain}`;
  if (namespace === 'default' || namespace === 'vigil-soc') return `vigil.${domain}`;
  return `${namespace}-vigil.${domain}`;
}

export function printVigilCliHelp() {
  console.log(`Usage: vigilante vigil <subcommand> [options]

Subcommands:
  sync        Sync OpenLDAP 'vigil' group users and roles into Vigil SOC via SCIM 2.0
  status      Show Vigil SOC <-> OpenLDAP sync configuration and cluster readiness
  bootstrap   Re-run Vigil OIDC SSO + SCIM service-account bootstrap inside the cluster

Options:
  --namespace, -n <ns>      Target Vigil namespace (default: vigil-soc)
  --release <name>          Helm release name (default: derived from namespace)
  --domain, -d <domain>     Appliance/cluster top-level domain
  --cluster-name <name>     Cluster name override
  --provider <k3d|k3s>      Cluster provider override
  --dry-run                 Show planned SCIM changes without applying (sync only)
  --force-mass-deactivation Allow sync that deactivates >50% / empties a tracked group (sync only; use deliberately)
  --remint                  Rotate Vigil SCIM directory-sync bearer token (bootstrap only)
  --json                    Emit machine-readable JSON output
`);
}

/**
 * CLI handler for `vigilante vigil <sync|status|bootstrap>`.
 */
export async function runVigilCli(args = [], flags = {}) {
  const sub = args[0] && !args[0].startsWith('-') ? args[0] : 'status';
  if (sub === 'help' || args.includes('--help') || args.includes('-h') || flags?.help || flags?.h) {
    printVigilCliHelp();
    return 0;
  }

  const cfg = loadConfig();
  const namespace = readArgOption(args, flags, 'namespace', 'n', 'vigil-soc') || 'vigil-soc';
  const releaseName = resolveDefaultReleaseName(
    namespace,
    readArgOption(args, flags, 'release', null, null)
  );
  const domain = readArgOption(
    args,
    flags,
    'domain',
    'd',
    cfg.defaults?.domain || 'vigilante.local'
  );
  const clusterName = readArgOption(
    args,
    flags,
    'cluster-name',
    null,
    flags?.instance || flags?.clusterName || cfg.defaults?.clusterName || 'vigilante-dev'
  );
  const provider =
    readBoolOption(args, flags, 'k3s')
      ? 'k3s'
      : readArgOption(args, flags, 'provider', null, cfg.defaults?.clusterProvider || null);
  const jsonOutput = readBoolOption(args, flags, 'json');

  try {
    if (sub === 'status') {
      const status = await getVigilLdapSyncStatus({
        namespace,
        releaseName,
        clusterName,
        provider
      });
      if (jsonOutput) {
        console.log(JSON.stringify(status, null, 2));
      } else {
        console.log(`Vigil LDAP Integration Status (${status.namespace}/${status.releaseName}):`);
        console.log(`  OpenLDAP Enabled:  ${status.ldapEnabled ? 'yes' : 'no'}`);
        console.log(`  Vigil Group:       ${status.vigilGroup} (${status.vigilGroupFound ? `${status.vigilMemberCount} members` : 'not found'})`);
        console.log(`  Members:           ${status.vigilMembers.length ? status.vigilMembers.join(', ') : '(none)'}`);
        console.log(`  SCIM Configured:   ${status.configured ? 'yes' : 'no'}`);
        console.log(`  Dex OIDC Ready:    ${status.dexReady ? 'yes' : 'no'}`);
        console.log(`  Sync CronJob:      ${status.cronJobPresent ? 'installed' : 'not installed'}`);
        console.log(`  Last Sync At:      ${status.lastSyncAt || 'never'}`);
        if (status.ldapError) console.log(`  LDAP Error:        ${status.ldapError}`);
        if (status.clusterError) console.log(`  Cluster Error:     ${status.clusterError}`);
        if (status.stateError) console.log(`  State Error:       ${status.stateError}`);
      }
      // V23/V31: status errors are not exit 0.
      return status.ldapError || status.clusterError || status.stateError ? 1 : 0;
    }

    if (sub === 'sync') {
      const dryRun = readBoolOption(args, flags, 'dry-run');
      const res = await syncLdapGroupToVigilSoc({
        namespace,
        releaseName,
        clusterName,
        provider,
        dryRun,
        forceMassDeactivation: readBoolOption(args, flags, 'force-mass-deactivation'),
        onLog: jsonOutput ? null : msg => console.log(msg)
      });
      if (jsonOutput) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Sync ${dryRun ? '(dry-run) ' : ''}${res.ok ? 'complete' : 'PARTIAL'}: desired=${res.desiredUsers}, created=${res.created}, reactivated=${res.reactivated}, updated=${res.updated}, deactivated=${res.deactivated}, groupsSynced=${res.groupsSynced}, skipped=${res.skipped}`
        );
        for (const w of res.warnings || []) console.log(`  warning: ${w}`);
      }
      // V23: partial sync exits nonzero.
      return res.ok ? 0 : 1;
    }

    if (sub === 'bootstrap') {
      const remint = readBoolOption(args, flags, 'remint');
      const ingressHost = resolveDefaultIngressHost(namespace, domain);
      const res = await bootstrapVigilSsoAndScim({
        namespace,
        releaseName,
        ingressHost,
        domain,
        clusterName,
        provider,
        forceRemint: remint,
        onLog: jsonOutput ? null : msg => console.log(msg)
      });
      const ok = res.ok !== false && !res.discoverWarning;
      if (jsonOutput) {
        const { scimToken: _redacted, ...safeRes } = res;
        console.log(JSON.stringify({ ...safeRes, ok, hasScimToken: Boolean(_redacted) }, null, 2));
      } else if (ok) {
        console.log(`Vigil SSO/SCIM bootstrap complete for https://${ingressHost} (version=${res.version}).`);
      } else {
        console.error(`Vigil SSO/SCIM bootstrap PARTIAL for https://${ingressHost}: ${res.discoverWarning || 'see warnings'}`);
      }
      return ok ? 0 : 1;
    }

    console.error(`Unknown vigil subcommand: '${sub}'.`);
    printVigilCliHelp();
    return 1;
  } catch (err) {
    if (jsonOutput) {
      console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }));
    } else {
      console.error(`[vigil] Error: ${err?.message || String(err)}`);
    }
    return 1;
  }
}
