import {
  PERMISSIONS,
  ROLES,
  loadAuthzStore,
  saveAuthzStore,
  initOwner,
  addPrincipal,
  removePrincipal,
  rotatePrincipalToken,
  decide,
  resolvePrincipalByToken,
  MIN_PASSWORD_LENGTH
} from '../engine/authz.js';
import {
  getVigilanteLdapStatus,
  authenticateLdapUser
} from '../engine/authz-ldap.js';
import { getVigilanteAuthzFile } from '../engine/config.js';

export const AUTHZ_USAGE = `Usage: vigilante authz <command> [options]

Secrets (passwords, tokens) are NEVER accepted on the command line —
they would be visible in \`ps\` and shell history. Supply them via
$VIGILANTE_AUTHZ_PASSWORD / $VIGILANTE_AUTHZ_TOKEN, piped stdin
(first line), or the hidden prompt instead.

Commands:
  init [--name <name>]            Create the store and its first owner principal
                                  (password via prompt/env/stdin; a specific
                                  token only via $VIGILANTE_AUTHZ_TOKEN;
                                  empty password generates a token)
  add <name> [options]            Add a principal (token printed once)
    --role <role>                 ${ROLES.join(' | ')} (default: viewer)
    --kind <kind>                 human | service (default: human)
    --oidc-subject <sub>          Map an OIDC identity instead of issuing a token
    --ldap-uid <uid>              Map an OpenLDAP UID (e.g. uid=alice)
    --grant <permission>          Extra permission grant (repeatable)
    --scope-module <moduleId>     Scope grant to a specific module
    --scope-namespace <ns>        Scope grant to a specific namespace
    --scope-cluster <name>        Scope grant to a specific cluster
  list                            List principals (never prints secrets)
  revoke <principal-id>           Remove a principal
  rotate <principal-id>           Issue a replacement token or password (printed once)
                                  (new password via prompt/env/stdin;
                                  empty password generates a token)
  check <permission>              Dry-run a permission check, prints the decision reason
                                  (token via $VIGILANTE_AUTHZ_TOKEN, piped
                                  stdin, or hidden prompt — never argv)
    --module <moduleId>           Target module
    --namespace <ns>              Target namespace
    --cluster <name>              Target cluster
    --source loopback|any         Caller source (default: any)
    --auth-method <method>        session | token | oidc | ldap | any (default: token)
  ldap-status                     Inspect Axonwall OpenLDAP integration & reachability
  ldap-test <username>            Test OpenLDAP user bind and CASL role resolution
                                  (password via stdin, $VIGILANTE_LDAP_TEST_PASSWORD,
                                  or hidden prompt — never argv)
`;

/**
 * Read a secret without ever putting it in argv: $ENV_VAR, else piped
 * stdin (first line), else a hidden TTY prompt (echo disabled).
 * Returns '' when nothing was given.
 * @param {string} envVar
 * @param {string} prompt
 * @returns {Promise<string>}
 */
async function readSecretFromEnvStdinOrPrompt(envVar, prompt) {
  const fromEnv = process.env[envVar];
  if (fromEnv) return fromEnv;

  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8').split('\n')[0].trim();
  }

  process.stdout.write(prompt);
  return new Promise(resolve => {
    const stdin = process.stdin;
    let password = '';
    const cleanup = () => {
      stdin.removeListener('data', onData);
      if (stdin.setRawMode) stdin.setRawMode(false);
      stdin.pause();
    };
    const onData = chunk => {
      for (const ch of chunk.toString('utf8')) {
        if (ch === '\n' || ch === '\r') {
          cleanup();
          process.stdout.write('\n');
          resolve(password);
          return;
        }
        if (ch === '\u0003') {
          // Ctrl-C: abort without authenticating.
          cleanup();
          process.stdout.write('\n');
          resolve('');
          return;
        }
        if (ch === '\u007f') {
          password = password.slice(0, -1);
          continue;
        }
        password += ch;
      }
    };
    if (stdin.setRawMode) stdin.setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

/**
 * A secret flag on the command line is visible in `ps` and shell
 * history. Refuse every argv spelling of the named flags, including
 * the --flag=value form the flag parser would otherwise misread as a
 * key named "flag=value".
 * @param {string[]} restArgs
 * @param {...string} names
 * @returns {boolean}
 */
function hasArgvSecret(restArgs, ...names) {
  return names.some((name) =>
    restArgs.some((a) => a === `--${name}` || a.startsWith(`--${name}=`))
  );
}

export async function runAuthzCli(args = []) {
  const sub = args[0];
  const rest = args.slice(1);

  if (!sub || sub === '--help' || sub === '-h') {
    console.log(AUTHZ_USAGE);
    return 0;
  }

  // Parse simple flags
  const flags = {};
  const positional = [];
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = rest[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }

  const filePath = getVigilanteAuthzFile();

  if (sub === 'init') {
    // R61: a password/token on the command line is visible in `ps` and
    // shell history. Refuse every argv spelling, exactly as ldap-test
    // does. The password comes from $VIGILANTE_AUTHZ_PASSWORD, piped
    // stdin, or the hidden prompt; a specific token only from
    // $VIGILANTE_AUTHZ_TOKEN. Empty password generates a token.
    if (flags.password !== undefined || flags.token !== undefined || hasArgvSecret(rest, 'password', 'token')) {
      console.error('✖ Error: `authz init` no longer accepts a password or token on the command line (visible in `ps` and shell history).');
      console.error('  Set VIGILANTE_AUTHZ_PASSWORD / VIGILANTE_AUTHZ_TOKEN, pipe it via stdin, or type it at the prompt.');
      return 1;
    }
    try {
      const name = flags.name || positional[0] || 'Owner';
      const password = await readSecretFromEnvStdinOrPrompt('VIGILANTE_AUTHZ_PASSWORD', 'Owner password (leave empty for a generated token): ');
      const token = process.env.VIGILANTE_AUTHZ_TOKEN || '';

      const res = await initOwner({ name, password, token }, filePath);
      console.log(`\n🛡️  VIGILANTE AUTHZ INITIALIZED`);
      console.log('='.repeat(65));
      console.log(`Principal ID: ${res.principal.id}`);
      console.log(`Name:         ${res.principal.name}`);
      console.log(`Role:         ${res.principal.role}`);
      console.log(`Store:        ${filePath}\n`);
      console.log(
        res.isCustomPassword
          ? `Owner password set for ${res.principal.name}.`
          : `Owner token (shown once — store it now, it cannot be recovered):\n  ${res.secret}`
      );
      console.log('\nUse this token/password to log in or authenticate API requests.\n');
      return 0;
    } catch (err) {
      console.error(`✖ Error initializing authz: ${err.message}`);
      return 1;
    }
  }

  if (sub === 'list') {
    const loaded = loadAuthzStore(filePath);
    if (loaded.state === 'disabled') {
      console.log('Authorization is disabled (VIGILANTE_AUTHZ=off).');
      return 0;
    }
    if (loaded.state === 'invalid') {
      console.error(`✖ Authorization store at ${filePath} is invalid: ${loaded.error}`);
      return 1;
    }
    const store = loaded.store || { principals: [] };
    console.log(`\n👥 VIGILANTE PRINCIPALS (${store.principals.length})`);
    console.log('='.repeat(70));
    if (store.principals.length === 0) {
      console.log('No principals found. Run `vigilante authz init` to create the initial owner.');
      return 0;
    }
    store.principals.forEach((p, idx) => {
      const status = p.disabled ? '🔴 DISABLED' : '🟢 ACTIVE';
      console.log(`[${idx + 1}] ${p.name} (${p.id}) [${p.role.toUpperCase()}] ${status}`);
      console.log(
        `    Kind: ${p.kind} | Has Token: ${Boolean(p.tokenHash)} | OIDC: ${p.oidcSubject || 'None'} | LDAP: ${p.ldapUid || 'None'}`
      );
      if (p.grants && p.grants.length > 0) {
        console.log(`    Grants (${p.grants.length}): ${p.grants.map(g => g.permission).join(', ')}`);
      }
      if (p.revocations && p.revocations.length > 0) {
        console.log(`    Revocations: ${p.revocations.join(', ')}`);
      }
      console.log();
    });
    return 0;
  }

  if (sub === 'add') {
    const name = positional[0] || flags.name;
    if (!name) {
      console.error('✖ Error: Principal name is required (`vigilante authz add <name>`)');
      return 1;
    }
    const role = flags.role || 'viewer';
    const kind = flags.kind || 'human';
    const oidcSubject = flags['oidc-subject'] || flags.oidc;
    const ldapUid = flags['ldap-uid'] || flags.ldap;

    const grants = [];
    if (flags.grant) {
      const grantList = Array.isArray(flags.grant) ? flags.grant : [flags.grant];
      for (const g of grantList) {
        const scope = {};
        if (flags['scope-module']) scope.moduleId = flags['scope-module'];
        if (flags['scope-namespace']) scope.namespace = flags['scope-namespace'];
        if (flags['scope-cluster']) scope.clusterName = flags['scope-cluster'];
        grants.push({
          permission: g,
          scope: Object.keys(scope).length ? scope : undefined
        });
      }
    }

    try {
      const res = await addPrincipal({ name, kind, role, oidcSubject, ldapUid, grants }, filePath);
      console.log(`\n✔ Principal created: ${res.principal.name} (${res.principal.id})`);
      console.log(`Role: ${res.principal.role} | Kind: ${res.principal.kind}`);
      if (res.principal.ldapUid) {
        console.log(`LDAP UID: ${res.principal.ldapUid}`);
      }
      if (res.token) {
        console.log(`\nToken (shown once — store it now, it cannot be recovered):\n  ${res.token}\n`);
      }
      return 0;
    } catch (err) {
      console.error(`✖ Error adding principal: ${err.message}`);
      return 1;
    }
  }

  if (sub === 'revoke') {
    const id = positional[0];
    if (!id) {
      console.error('✖ Error: Principal ID is required (`vigilante authz revoke <principal-id>`)');
      return 1;
    }
    try {
      await removePrincipal(id, filePath);
      console.log(`✔ Principal '${id}' removed from authorization store.`);
      return 0;
    } catch (err) {
      console.error(`✖ Error removing principal: ${err.message}`);
      return 1;
    }
  }

  if (sub === 'rotate') {
    const id = positional[0];
    if (!id) {
      console.error('✖ Error: Principal ID is required (`vigilante authz rotate <principal-id>`)');
      return 1;
    }
    // R61: refuse the password on argv, like init and ldap-test.
    if (flags.password !== undefined || hasArgvSecret(rest, 'password')) {
      console.error('✖ Error: `authz rotate` no longer accepts a password on the command line (visible in `ps` and shell history).');
      console.error('  Set VIGILANTE_AUTHZ_PASSWORD, pipe it via stdin, or type it at the prompt.');
      return 1;
    }
    try {
      const password = await readSecretFromEnvStdinOrPrompt('VIGILANTE_AUTHZ_PASSWORD', 'New password (leave empty for a generated token): ');
      const res = await rotatePrincipalToken(id, { password }, filePath);
      console.log(`✔ Credential rotated for principal '${id}'.`);
      console.log(
        res.isCustomPassword
          ? `New custom password configured.`
          : `New token (shown once — store it now):\n  ${res.secret}\n`
      );
      return 0;
    } catch (err) {
      console.error(`✖ Error rotating credential: ${err.message}`);
      return 1;
    }
  }

  if (sub === 'check') {
    // R61: the token used to be positional[0], visible in `ps` and
    // shell history. The permission is now the only positional; the
    // token comes from $VIGILANTE_AUTHZ_TOKEN, piped stdin, or the
    // hidden prompt. The old two-positional form is refused, not
    // silently reinterpreted — the first positional used to be a secret.
    if (flags.token !== undefined || hasArgvSecret(rest, 'token')) {
      console.error('✖ Error: `authz check` no longer accepts a token on the command line (visible in `ps` and shell history).');
      console.error('  Set VIGILANTE_AUTHZ_TOKEN, pipe it via stdin, or type it at the prompt.');
      return 1;
    }
    if (positional.length >= 2) {
      console.error('✖ Error: `authz check` no longer takes the token as a positional argument.');
      console.error('  Use: VIGILANTE_AUTHZ_TOKEN=<token> vigilante authz check <permission>');
      console.error('  or:  echo "$TOKEN" | vigilante authz check <permission>');
      return 1;
    }
    const permission = positional[0];
    if (!permission) {
      console.error('✖ Error: Permission is required (`vigilante authz check <permission>`)');
      return 1;
    }
    const secret = await readSecretFromEnvStdinOrPrompt('VIGILANTE_AUTHZ_TOKEN', 'Token: ');
    if (!secret) {
      console.error('✖ Error: No token provided (stdin, $VIGILANTE_AUTHZ_TOKEN, or prompt).');
      return 1;
    }
    const loaded = loadAuthzStore(filePath);
    const principal = resolvePrincipalByToken(loaded.store, secret);
    const target = {};
    if (flags.module) target.moduleId = flags.module;
    if (flags.namespace) target.namespace = flags.namespace;
    if (flags.cluster) target.clusterName = flags.cluster;

    const opts = {
      source: flags.source || 'any',
      authMethod: flags['auth-method'] || 'token'
    };

    const decision = decide(loaded, principal, permission, target, opts);
    console.log(`\nDecision: ${decision.allowed ? '✅ ALLOWED' : '❌ DENIED'}`);
    console.log(`Reason:   ${decision.reason}`);
    console.log(`Principal: ${principal ? `${principal.name} (${principal.id})` : 'unauthenticated'}\n`);
    return decision.allowed ? 0 : 1;
  }

  if (sub === 'ldap-status') {
    const st = await getVigilanteLdapStatus();
    console.log(`\n🔐 VIGILANTE OPENLDAP INTEGRATION STATUS`);
    console.log('='.repeat(65));
    console.log(`Enabled:        ${st.enabled ? 'YES' : 'NO'}`);
    console.log(`Reachable:      ${st.reachable ? '🟢 ONLINE' : '🔴 OFFLINE'}`);
    console.log(`Source:         ${st.source}${st.discoveredPath ? ` (${st.discoveredPath})` : ''}`);
    console.log(`URI:            ${st.uri}`);
    console.log(`Base DN:        ${st.baseDN}`);
    console.log(`Service Bind:   ${st.bindDN || '(anonymous / direct bind)'}`);
    console.log(`Auto-Provision: ${st.autoProvisionPrincipals ? 'YES' : 'NO'}`);
    console.log(`Break-Glass:    ${st.allowLocalBreakGlass ? 'YES' : 'NO'}`);
    console.log(`Default Role:   ${st.defaultRole || '(none — unmapped users are denied)'}`);
    console.log(`Role Mappings:`);
    console.log(`  owner:    ${(st.roleMapping.ownerGroups || []).join(', ')}`);
    console.log(`  admin:    ${(st.roleMapping.adminGroups || []).join(', ')}`);
    console.log(`  operator: ${(st.roleMapping.operatorGroups || []).join(', ')}`);
    console.log(`  viewer:   ${(st.roleMapping.viewerGroups || []).join(', ')}\n`);
    return 0;
  }

  if (sub === 'ldap-test') {
    const username = flags.username || positional[0];
    // A password on the command line is visible in `ps` and shell
    // history. Refuse every argv spelling of it (second positional,
    // --password, --password=..., and a positional after --username)
    // instead of silently ignoring one of them.
    const argvPassword =
      flags.password !== undefined ||
      positional[1] !== undefined ||
      (flags.username !== undefined && positional[0] !== undefined) ||
      rest.some(a => a === '--password' || a.startsWith('--password='));
    if (argvPassword) {
      console.error('✖ Error: `ldap-test` no longer accepts a password on the command line (visible in `ps` and shell history).');
      console.error('  Pipe it via stdin, set VIGILANTE_LDAP_TEST_PASSWORD, or type it at the prompt.');
      return 1;
    }
    if (!username) {
      console.error('✖ Error: Usage: `vigilante authz ldap-test <username>`');
      return 1;
    }
    const password = await readSecretFromEnvStdinOrPrompt('VIGILANTE_LDAP_TEST_PASSWORD', 'Password: ');
    if (!password) {
      console.error('✖ Error: No password provided (stdin, $VIGILANTE_LDAP_TEST_PASSWORD, or prompt).');
      return 1;
    }
    const res = await authenticateLdapUser(username, password);
    if (!res.ok) {
      console.error(`\n✖ OpenLDAP authentication failed [${res.code}]: ${res.error}\n`);
      return 1;
    }
    console.log(`\n✅ OPENLDAP AUTHENTICATION SUCCEEDED`);
    console.log('='.repeat(65));
    console.log(`Username:     ${res.username}`);
    console.log(`User DN:      ${res.userDN}`);
    console.log(`Display Name: ${res.displayName}`);
    console.log(`Email:        ${res.email || 'N/A'}`);
    console.log(`Groups:       ${(res.groups || []).join(', ') || '(none)'}`);
    console.log(`Mapped Role:  ${res.role.toUpperCase()}\n`);
    return 0;
  }

  console.error(`Unknown authz command '${sub}'. Run \`vigilante authz --help\` for usage.`);
  return 1;
}
