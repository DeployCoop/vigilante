import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import { load as yamlLoad } from 'js-yaml';
import { ModuleRegistry, globalModuleRegistry } from '../src/modules/registry.js';
import { getDomainHosts } from '../src/engine/hosts.js';
import {
  resolveBloodhoundPostgresPassword,
  resolveBloodhoundNeo4jPassword,
  resolveBloodhoundAdminPassword,
  getBloodhoundPostgresPasswordFile,
  getBloodhoundNeo4jPasswordFile,
  getBloodhoundAdminPasswordFile
} from '../src/modules/bloodhound/index.js';
import {
  resolveVigilSocPostgresPassword,
  getVigilPostgresPasswordFile
} from '../src/modules/vigil-soc/index.js';

async function runTests() {
  console.log('🧪 Testing Modules System & Dependency Resolver...');

  // Test 1: Global registry default modules
  const allModules = globalModuleRegistry.getAll();
  const ids = allModules.map(m => m.id);

  if (!ids.includes('opensearch') || !ids.includes('vigil-soc') || !ids.includes('kctf') || !ids.includes('openvas') || !ids.includes('wazuh') || !ids.includes('flamingo') || !ids.includes('falco') || !ids.includes('suricata') || !ids.includes('zeek') || !ids.includes('zap') || !ids.includes('bloodhound') || !ids.includes('redairange') || !ids.includes('artex')) {
    throw new Error(`Expected default modules, got: ${JSON.stringify(ids)}`);
  }
  console.log('✔ Test 1 passed: Default modules registered in globalModuleRegistry.');

  // Test 2: Dependency resolution
  const resolved = globalModuleRegistry.resolveModules(['vigil-soc']);
  const resolvedIds = resolved.map(m => m.id);

  if (resolvedIds[0] !== 'opensearch' || resolvedIds[1] !== 'vigil-soc') {
    throw new Error(`Expected ['opensearch', 'vigil-soc'] in dependency order, got: ${JSON.stringify(resolvedIds)}`);
  }
  console.log('✔ Test 2 passed: Dependency resolution ordered opensearch before vigil-soc.');

  const wazuhOnly = globalModuleRegistry.resolveModules(['wazuh']).map(m => m.id);
  if (wazuhOnly.length !== 1 || wazuhOnly[0] !== 'wazuh') {
    throw new Error(`Expected wazuh to resolve with no dependencies, got: ${JSON.stringify(wazuhOnly)}`);
  }
  const withWazuh = globalModuleRegistry.resolveModules(['wazuh', 'vigil-soc']).map(m => m.id);
  if (withWazuh.indexOf('opensearch') > withWazuh.indexOf('vigil-soc') || !withWazuh.includes('wazuh')) {
    throw new Error(`Expected wazuh plus opensearch before vigil-soc, got: ${JSON.stringify(withWazuh)}`);
  }

  const flamingoOnly = globalModuleRegistry.resolveModules(['flamingo']).map(m => m.id);
  if (flamingoOnly.length !== 1 || flamingoOnly[0] !== 'flamingo') {
    throw new Error(`Expected flamingo to resolve with no dependencies, got: ${JSON.stringify(flamingoOnly)}`);
  }

  for (const mId of ['falco', 'suricata', 'zeek', 'zap', 'bloodhound']) {
    const resMod = globalModuleRegistry.resolveModules([mId]).map(m => m.id);
    if (resMod.length !== 1 || resMod[0] !== mId) {
      throw new Error(`Expected ${mId} to resolve standalone, got: ${JSON.stringify(resMod)}`);
    }
  }

  // Test 3: Circular dependency detection
  const testRegistry = new ModuleRegistry();
  testRegistry.modules.clear();
  testRegistry.register({ id: 'mod-a', dependencies: ['mod-b'] });
  testRegistry.register({ id: 'mod-b', dependencies: ['mod-a'] });

  let threwCircular = false;
  try {
    testRegistry.resolveModules(['mod-a']);
  } catch (err) {
    if (err.message.includes('Circular dependency')) {
      threwCircular = true;
    }
  }

  if (!threwCircular) {
    throw new Error('Expected circular dependency error but none was thrown');
  }
  console.log('✔ Test 3 passed: Circular dependency correctly detected and rejected.');

  // Test 4: Domain hosts include subdomains
  const hosts = getDomainHosts({ domain: 'vigilante.local' });
  if (!hosts.includes('siem.vigilante.local') || !hosts.includes('vigil.vigilante.local') || !hosts.includes('wazuh.vigilante.local') || !hosts.includes('flamingo.vigilante.local')) {
    throw new Error(`Expected siem, vigil, wazuh, and flamingo hostnames, got: ${JSON.stringify(hosts)}`);
  }
  console.log('✔ Test 4 passed: getDomainHosts maps siem, vigil, wazuh, and flamingo subdomains.');

  // Test 5: simulateThreats exists on opensearch and vigil-soc
  const opensearch = globalModuleRegistry.get('opensearch');
  const vigilSoc = globalModuleRegistry.get('vigil-soc');

  if (typeof opensearch.simulateThreats !== 'function') {
    throw new Error('OpenSearch module must have simulateThreats function');
  }
  if (typeof vigilSoc.simulateThreats !== 'function') {
    throw new Error('Vigil SOC module must have simulateThreats function');
  }
  console.log('✔ Test 5 passed: simulateThreats function supported across modules.');

  // Test 6: uninstallModule method and mock invocation
  if (typeof globalModuleRegistry.uninstallModule !== 'function') {
    throw new Error('globalModuleRegistry must have uninstallModule method');
  }
  let mockUninstalled = false;
  let mockDeleteNamespace = null;
  const mockRegistry = new ModuleRegistry();
  mockRegistry.modules.clear();
  mockRegistry.register({
    id: 'mock-mod',
    name: 'Mock Module',
    async uninstall({ deleteNamespace }) {
      mockUninstalled = true;
      mockDeleteNamespace = deleteNamespace;
    },
    async install() {}
  });

  await mockRegistry.uninstallModule({ moduleId: 'mock-mod', deleteNamespace: false });
  if (!mockUninstalled || mockDeleteNamespace !== false) {
    throw new Error('uninstallModule failed to invoke module uninstall with deleteNamespace: false');
  }
  console.log('✔ Test 6 passed: uninstallModule executes successfully preserving namespace.');

  // Test 7: resetModule method and mock invocation
  if (typeof globalModuleRegistry.resetModule !== 'function') {
    throw new Error('globalModuleRegistry must have resetModule method');
  }
  let resetPhases = [];
  mockRegistry.register({
    id: 'mock-reset-mod',
    name: 'Mock Reset Module',
    async uninstall({ deleteNamespace, provider }) {
      resetPhases.push(`uninstall(deleteNamespace=${deleteNamespace},provider=${provider})`);
    },
    async install({ domain, provider, options }) {
      resetPhases.push(`install(domain=${domain},provider=${provider},optionsProvider=${options?.provider})`);
    }
  });

  await mockRegistry.resetModule({ moduleId: 'mock-reset-mod', domain: 'test.local', provider: 'k3s' });
  if (resetPhases.length !== 2 || resetPhases[0] !== 'uninstall(deleteNamespace=false,provider=k3s)' || resetPhases[1] !== 'install(domain=test.local,provider=k3s,optionsProvider=k3s)') {
    throw new Error(`resetModule unexpected phase sequence: ${JSON.stringify(resetPhases)}`);
  }
  console.log('✔ Test 7 passed: resetModule executes two-phase teardown and reinstall cleanly.');

  // Test 8: vigil-soc chart version and 1.2.0 image rendering
  const vigilChartYamlPath = path.resolve('src/modules/vigil-soc/charts/vigil/Chart.yaml');
  const vigilChartYaml = await fs.readFile(vigilChartYamlPath, 'utf8');
  if (!vigilChartYaml.includes('version: 1.2.0') || !vigilChartYaml.includes('appVersion: 1.2.0')) {
    throw new Error('vigil-soc Chart.yaml must specify version 1.2.0 and appVersion 1.2.0');
  }

  // Verify daemon-statefulset template includes state volume mount and VIGIL_DIR fix for issue #1152
  const daemonStatefulsetPath = path.resolve('src/modules/vigil-soc/charts/vigil/templates/daemon-statefulset.yaml');
  const daemonTemplate = await fs.readFile(daemonStatefulsetPath, 'utf8');
  if (!daemonTemplate.includes('vigil.stateVolumeMount') || !daemonTemplate.includes('vigil.stateEnv')) {
    throw new Error('daemon-statefulset.yaml must include vigil.stateVolumeMount and vigil.stateEnv');
  }
  console.log('✔ Test 8 passed: vigil-soc chart upgraded to 1.2.0 with VIGIL_DIR state volume mount.');

  // Test 9: getModuleStatuses collects every module's status and isolates failures
  // (the web /api/status route calls this method; it must exist and must not
  // let one module's failed probe fail the whole collection)
  const statusRegistry = new ModuleRegistry();
  statusRegistry.modules.clear();
  let seenContext = null;
  statusRegistry.register({
    id: 'healthy',
    name: 'Healthy Module',
    status: async (ctx) => {
      seenContext = ctx;
      return { id: 'healthy', name: 'Healthy Module', installed: true, status: 'running' };
    }
  });
  statusRegistry.register({
    id: 'broken',
    name: 'Broken Module',
    status: async () => {
      throw new Error('kubectl unreachable');
    }
  });
  const statuses = await statusRegistry.getModuleStatuses('cluster-x', 'example.local', 'k3s');
  if (statuses.length !== 2) {
    throw new Error(`Expected 2 module statuses, got ${statuses.length}`);
  }
  if (statuses[0].id !== 'healthy' || statuses[0].status !== 'running' || statuses[0].installed !== true) {
    throw new Error(`Healthy module status not passed through: ${JSON.stringify(statuses[0])}`);
  }
  if (statuses[1].id !== 'broken' || statuses[1].status !== 'Unknown' || statuses[1].installed !== null || !String(statuses[1].details).includes('kubectl unreachable')) {
    throw new Error(`Broken module must degrade to Unknown/installed:null, got: ${JSON.stringify(statuses[1])}`);
  }
  if (!seenContext || seenContext.clusterName !== 'cluster-x' || seenContext.domain !== 'example.local' || seenContext.provider !== 'k3s') {
    throw new Error(`status() must receive { clusterName, domain, provider }, got: ${JSON.stringify(seenContext)}`);
  }
  if (typeof globalModuleRegistry.getModuleStatuses !== 'function') {
    throw new Error('globalModuleRegistry must expose getModuleStatuses for the /api/status route');
  }
  console.log('✔ Test 9 passed: getModuleStatuses collects statuses, forwards cluster/domain, and isolates per-module failures.');

  // Test 10: OpenCTI module registration + chart contents
  const opencti = new ModuleRegistry().get('opencti');
  if (!opencti) {
    throw new Error('Module registry must include opencti');
  }
  if (opencti.id !== 'opencti' || JSON.stringify(opencti.dependencies) !== JSON.stringify(['opensearch'])) {
    throw new Error(`opencti module must declare dependencies ['opensearch'], got: ${JSON.stringify(opencti.dependencies)}`);
  }
  const openctiRuntime = opencti.getRuntimeInfo();
  if (openctiRuntime.platformImage !== 'opencti/platform:7.261127.0' || openctiRuntime.workerImage !== 'opencti/worker:7.261127.0') {
    throw new Error(`opencti runtime images must pin 7.261127.0, got: ${openctiRuntime.platformImage} / ${openctiRuntime.workerImage}`);
  }
  if (opencti.namespace !== 'opencti') {
    throw new Error(`opencti module namespace must be 'opencti', got: ${opencti.namespace}`);
  }
  const openctiChartYaml = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/Chart.yaml'), 'utf8');
  if (!openctiChartYaml.includes('version: 0.1.0') || !openctiChartYaml.includes('appVersion: 7.261127.0')) {
    throw new Error('opencti Chart.yaml must specify version 0.1.0 and appVersion 7.261127.0');
  }
  // R44: the module version tracks the chart version — the install passes
  // --version <this.version>, so a drift here would fail the install.
  if (opencti.version !== '0.1.0') {
    throw new Error(`opencti module version must track Chart.yaml version 0.1.0, got: ${opencti.version}`);
  }
  if (openctiRuntime.s3Image !== 'pgsty/silo:RELEASE.2026-11-12T00-00-00Z') {
    throw new Error(`opencti s3Image must pin RELEASE.2026-11-12T00-00-00Z, got: ${openctiRuntime.s3Image}`);
  }
  const platformTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/platform-deployment.yaml'), 'utf8');
  for (const needle of ['ELASTICSEARCH__ENGINE_CLIENT', 'ELASTICSEARCH__URL', 'APP__ADMIN__TOKEN', 'RABBITMQ__HOSTNAME', 'MINIO__ENDPOINT', 'REDIS__PASSWORD', 'MINIO__USE_SSL', 'RABBITMQ__MANAGEMENT_SSL', 'NODE_EXTRA_CA_CERTS', 'internal-tls-ca']) {
    if (!platformTemplate.includes(needle)) {
      throw new Error(`platform-deployment.yaml must set ${needle}`);
    }
  }
  for (const [name, re] of [['MINIO__USE_SSL', /MINIO__USE_SSL[\s\S]{0,80}value: "true"/], ['RABBITMQ__MANAGEMENT_SSL', /RABBITMQ__MANAGEMENT_SSL[\s\S]{0,80}value: "true"/]]) {
    if (!re.test(platformTemplate)) {
      throw new Error(`platform-deployment.yaml must enable TLS for ${name} (value: "true")`);
    }
  }
  const secretTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/secret.yaml'), 'utf8');
  for (const needle of ['secrets.adminPassword', 'secrets.adminToken', 'secrets.rabbitmqPassword', 'secrets.minioPassword', 'secrets.redisPassword']) {
    if (!secretTemplate.includes(needle) || !secretTemplate.includes('required')) {
      throw new Error(`secret.yaml must require ${needle} instead of shipping a default`);
    }
  }
  // R37: Redis requires a password, MinIO serves HTTPS, RabbitMQ's
  // management listener is TLS with certs + config mounted.
  const redisTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/redis-deployment.yaml'), 'utf8');
  if (!redisTemplate.includes('--requirepass') || !redisTemplate.includes('$(REDIS_PASSWORD)') || !redisTemplate.includes('REDIS_PASSWORD')) {
    throw new Error('redis-deployment.yaml must run redis-server --requirepass "$(REDIS_PASSWORD)" from the credentials Secret');
  }
  const minioTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/minio-deployment.yaml'), 'utf8');
  if (!minioTemplate.includes('--certs-dir') || !minioTemplate.includes('internal-tls') || !minioTemplate.includes('public.crt')) {
    throw new Error('minio-deployment.yaml must serve TLS via --certs-dir with the internal TLS Secret mounted as public.crt/private.key');
  }
  const rabbitmqTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/rabbitmq-deployment.yaml'), 'utf8');
  if (!rabbitmqTemplate.includes('rabbitmq-config') || !rabbitmqTemplate.includes('internal-tls') || !rabbitmqTemplate.includes('rabbitmq.conf')) {
    throw new Error('rabbitmq-deployment.yaml must mount the rabbitmq-config ConfigMap and the internal TLS Secret');
  }
  const tlsSecretTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/tls-secret.yaml'), 'utf8');
  for (const needle of ['genCA', 'genSignedCert', 'lookup', 'opencti-internal-tls', 'ca.crt']) {
    if (!tlsSecretTemplate.includes(needle)) {
      throw new Error(`tls-secret.yaml must contain ${needle} (self-signed CA, reused on upgrade via lookup)`);
    }
  }
  const rabbitmqConfig = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/rabbitmq-config.yaml'), 'utf8');
  if (!rabbitmqConfig.includes('management.listener.ssl = true')) {
    throw new Error('rabbitmq-config.yaml must enable TLS on the management listener');
  }
  const chartValues = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/values.yaml'), 'utf8');
  if (chartValues.includes('tag: "latest"') || !chartValues.includes('tag: "RELEASE.2026-11-12T00-00-00Z"')) {
    throw new Error('values.yaml must pin the MinIO image tag (no :latest)');
  }
  // R05/R44: secrets travel via a 0600 --values file, never --set, and the
  // install pins the chart version.
  const moduleSource = await fs.readFile(path.resolve('src/modules/opencti/index.js'), 'utf8');
  if (moduleSource.includes("secrets.adminPassword=") || moduleSource.includes("secrets.adminToken=")) {
    throw new Error('opencti module must not pass credentials via --set');
  }
  if (!moduleSource.includes("'--values'") || !moduleSource.includes("'--version'")) {
    throw new Error('opencti module must pass secrets via --values and pin the chart with --version');
  }
  const workerTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/worker-deployment.yaml'), 'utf8');
  if (!workerTemplate.includes('OPENCTI_URL') || !workerTemplate.includes('OPENCTI_TOKEN')) {
    throw new Error('worker-deployment.yaml must point OPENCTI_URL at the platform service with OPENCTI_TOKEN from the Secret');
  }
  const ingressTemplate = await fs.readFile(path.resolve('src/modules/opencti/charts/opencti/templates/ingress.yaml'), 'utf8');
  if (!ingressTemplate.includes('opencti.fullname') || !ingressTemplate.includes('-platform')) {
    throw new Error('ingress.yaml must route to the platform Service');
  }
  const endpoints = await opencti.getEndpoints({ domain: 'vigilante.local' });
  if (!endpoints.some((e) => e.url === 'https://opencti.vigilante.local/graphql')) {
    throw new Error(`opencti endpoints must include the GraphQL URL, got: ${JSON.stringify(endpoints.map((e) => e.url))}`);
  }
  // No cluster in the sandbox: status() must report Not Installed honestly, not throw.
  const noCluster = await opencti.status({ domain: 'vigilante.local' });
  if (noCluster.installed !== false || noCluster.status !== 'Not Installed') {
    throw new Error(`opencti status with no cluster must be Not Installed, got: ${JSON.stringify(noCluster.status)}`);
  }
  console.log('✔ Test 10 passed: opencti module registered (opensearch dependency), chart pins 7.261127.0, secrets required, endpoints + honest no-cluster status.');

  // Test 11: bloodhound passwords are generated at install, never
  // published; vigil-soc pgAdmin ships no default and fails closed.
  const bloodhoundChartValues = yamlLoad(await fs.readFile(
    path.resolve('src/modules/bloodhound/charts/bloodhound/values.yaml'), 'utf8'));
  const bloodhoundChartRaw = await fs.readFile(
    path.resolve('src/modules/bloodhound/charts/bloodhound/values.yaml'), 'utf8');
  for (const section of ['postgres', 'neo4j', 'admin']) {
    if (bloodhoundChartValues[section].password !== '') {
      throw new Error(`bloodhound chart values must leave ${section}.password empty, got: ${JSON.stringify(bloodhoundChartValues[section].password)}`);
    }
  }
  for (const published of ['BloodHoundPostgresSecret123!', 'BloodHoundAdminSecret123!']) {
    if (bloodhoundChartRaw.includes(published)) {
      throw new Error(`bloodhound chart values.yaml must not contain the published password ${published}`);
    }
  }
  const bloodhoundModuleValues = yamlLoad(await fs.readFile(
    path.resolve('src/modules/bloodhound/values/bloodhound.yaml'), 'utf8'));
  const bloodhoundModuleRaw = await fs.readFile(
    path.resolve('src/modules/bloodhound/values/bloodhound.yaml'), 'utf8');
  if (bloodhoundModuleValues.neo4j.password !== '') {
    throw new Error('bloodhound module values must leave neo4j.password empty');
  }
  if (bloodhoundModuleRaw.includes('CustomNeo4jSecurePassword!')) {
    throw new Error('bloodhound module values must not contain the published Neo4j password');
  }
  const bloodhoundExampleRaw = await fs.readFile(
    path.resolve('values.example/bloodhound/bloodhound.yaml'), 'utf8');
  if (bloodhoundExampleRaw.includes('CustomNeo4jSecurePassword!')) {
    throw new Error('bloodhound example values must not contain the published Neo4j password');
  }
  // Every template consumption of the three passwords must fail loudly
  // when the value is missing.
  const bloodhoundAppTemplate = await fs.readFile(path.resolve('src/modules/bloodhound/charts/bloodhound/templates/app-deployment.yaml'), 'utf8');
  for (const needle of [
    'required "postgres.password is required',
    'required "neo4j.password is required',
    'required "admin.password is required'
  ]) {
    if (!bloodhoundAppTemplate.includes(needle)) {
      throw new Error(`app-deployment.yaml must require ${needle}`);
    }
  }
  const bloodhoundNeo4jTemplate = await fs.readFile(path.resolve('src/modules/bloodhound/charts/bloodhound/templates/neo4j-deployment.yaml'), 'utf8');
  if (!bloodhoundNeo4jTemplate.includes('required "neo4j.password is required')) {
    throw new Error('neo4j-deployment.yaml must require neo4j.password');
  }
  const bloodhoundPostgresTemplate = await fs.readFile(path.resolve('src/modules/bloodhound/charts/bloodhound/templates/postgres-statefulset.yaml'), 'utf8');
  if (!bloodhoundPostgresTemplate.includes('required "postgres.password is required')) {
    throw new Error('postgres-statefulset.yaml must require postgres.password');
  }
  // The module must pass the passwords via a generated --values file,
  // never --set (visible in ps / exec logs).
  const bloodhoundSource = await fs.readFile(path.resolve('src/modules/bloodhound/index.js'), 'utf8');
  for (const leak of ['postgres.password=', 'neo4j.password=', 'admin.password=']) {
    if (bloodhoundSource.includes(leak)) {
      throw new Error(`bloodhound module must not pass passwords via --set (${leak})`);
    }
  }
  if (!bloodhoundSource.includes("'--values'") || !bloodhoundSource.includes('resolveBloodhoundPostgresPassword()') || !bloodhoundSource.includes('resolveBloodhoundNeo4jPassword()') || !bloodhoundSource.includes('resolveBloodhoundAdminPassword()')) {
    throw new Error('bloodhound module must resolve all three passwords and pass them via a generated --values file');
  }
  // The three generated passwords are independent, URL-safe (they land
  // in connection strings), persisted 0600, and reused.
  const tempXdg = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-bloodhound-pw-'));
  const oldXdg = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = tempXdg;
  try {
    const pgPw = await resolveBloodhoundPostgresPassword();
    const neo4jPw = await resolveBloodhoundNeo4jPassword();
    const adminPw = await resolveBloodhoundAdminPassword();
    for (const [name, pw] of [['postgres', pgPw], ['neo4j', neo4jPw], ['admin', adminPw]]) {
      if (pw.length !== 32 || !/^[A-Za-z0-9_-]+$/.test(pw)) {
        throw new Error(`bloodhound ${name} password must be 32 URL-safe chars, got: ${JSON.stringify(pw)}`);
      }
    }
    if (pgPw === neo4jPw || pgPw === adminPw || neo4jPw === adminPw) {
      throw new Error('bloodhound passwords must be independent, not shared');
    }
    for (const [name, file] of [['postgres', getBloodhoundPostgresPasswordFile()], ['neo4j', getBloodhoundNeo4jPasswordFile()], ['admin', getBloodhoundAdminPasswordFile()]]) {
      const stat = await fs.stat(file);
      if ((stat.mode & 0o777) !== 0o600) {
        throw new Error(`bloodhound ${name} password file must be 0600, got ${(stat.mode & 0o777).toString(8)}`);
      }
    }
    if ((await resolveBloodhoundPostgresPassword()) !== pgPw || (await resolveBloodhoundNeo4jPassword()) !== neo4jPw || (await resolveBloodhoundAdminPassword()) !== adminPw) {
      throw new Error('bloodhound password resolves must return the persisted passwords');
    }
  } finally {
    if (oldXdg === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldXdg;
    await fs.rm(tempXdg, { recursive: true, force: true });
  }
  // Vigil-soc pgAdmin: disabled by default, no default password, and the
  // template already fails loudly when it is enabled without one.
  const vigilValues = yamlLoad(await fs.readFile(
    path.resolve('src/modules/vigil-soc/charts/vigil/values.yaml'), 'utf8'));
  if (vigilValues.pgadmin.enabled !== false) {
    throw new Error('pgAdmin must stay disabled by default');
  }
  if (vigilValues.pgadmin.auth.password !== '') {
    throw new Error('pgAdmin must ship no default password');
  }
  const vigilRaw = await fs.readFile(path.resolve('src/modules/vigil-soc/charts/vigil/values.yaml'), 'utf8');
  if (vigilRaw.includes('password: "admin"')) {
    throw new Error('vigil values.yaml must not contain the published pgAdmin password');
  }
  const pgadminTemplate = await fs.readFile(path.resolve('src/modules/vigil-soc/charts/vigil/templates/pgadmin-deployment.yaml'), 'utf8');
  if (!pgadminTemplate.includes('required "pgadmin.auth.password or pgadmin.auth.existingSecret is required"')) {
    throw new Error('pgadmin-deployment.yaml must require pgadmin.auth.password when no existingSecret is set');
  }
  console.log('✔ Test 11 passed: bloodhound passwords generated (independent, URL-safe, 0600, reused) via --values file, templates require them; pgAdmin disabled with no default, fails closed when enabled.');

  // Test 12: vigil-soc Postgres password is generated at install, never
  // published; Splunk ships no default and fails closed when enabled.
  const vigilChartValues = yamlLoad(await fs.readFile(
    path.resolve('src/modules/vigil-soc/charts/vigil/values.yaml'), 'utf8'));
  if (vigilChartValues.secrets.postgresPassword !== '') {
    throw new Error('vigil chart values must leave secrets.postgresPassword empty');
  }
  if (vigilChartValues.splunk.auth.password !== '') {
    throw new Error('vigil chart values must leave splunk.auth.password empty');
  }
  const vigilChartRaw = await fs.readFile(path.resolve('src/modules/vigil-soc/charts/vigil/values.yaml'), 'utf8');
  if (vigilChartRaw.includes('change-me-before-production')) {
    throw new Error('vigil chart values.yaml must not contain the published Postgres password');
  }
  const vigilModuleValues = yamlLoad(await fs.readFile(
    path.resolve('src/modules/vigil-soc/values/vigil.yaml'), 'utf8'));
  if (vigilModuleValues.secrets.postgresPassword !== '') {
    throw new Error('vigil module values must leave secrets.postgresPassword empty');
  }
  if (vigilModuleValues.secrets.anthropicApiKey !== '') {
    throw new Error('vigil module values must leave secrets.anthropicApiKey empty');
  }
  const vigilModuleRaw = await fs.readFile(path.resolve('src/modules/vigil-soc/values/vigil.yaml'), 'utf8');
  for (const published of ['vigil_dev_password_123', 'dummy-key-for-local-dev']) {
    if (vigilModuleRaw.includes(published)) {
      throw new Error(`vigil module values must not contain ${published}`);
    }
  }
  // The Splunk template already fails loudly when enabled without a
  // password or an existingSecret.
  const splunkTemplate = await fs.readFile(path.resolve('src/modules/vigil-soc/charts/vigil/templates/splunk-statefulset.yaml'), 'utf8');
  if (!splunkTemplate.includes('required "splunk.auth.password or splunk.auth.existingSecret is required"')) {
    throw new Error('splunk-statefulset.yaml must require splunk.auth.password when no existingSecret is set');
  }
  // The module must pass the password via a generated --values file,
  // never --set.
  const vigilSource = await fs.readFile(path.resolve('src/modules/vigil-soc/index.js'), 'utf8');
  if (vigilSource.includes('postgresPassword=')) {
    throw new Error('vigil-soc module must not pass the password via --set');
  }
  if (!vigilSource.includes("'--values'") || !vigilSource.includes('resolveVigilSocPostgresPassword()')) {
    throw new Error('vigil-soc module must resolve the Postgres password and pass it via a generated --values file');
  }
  // The generated password is URL-safe, persisted 0600, and reused.
  const tempXdgVigil = await fs.mkdtemp(path.join(os.tmpdir(), 'vigilante-test-vigil-pw-'));
  const oldXdgVigil = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = tempXdgVigil;
  try {
    const pw = await resolveVigilSocPostgresPassword();
    if (pw.length !== 32 || !/^[A-Za-z0-9_-]+$/.test(pw)) {
      throw new Error(`vigil postgres password must be 32 URL-safe chars, got: ${JSON.stringify(pw)}`);
    }
    const stat = await fs.stat(getVigilPostgresPasswordFile());
    if ((stat.mode & 0o777) !== 0o600) {
      throw new Error(`vigil postgres password file must be 0600, got ${(stat.mode & 0o777).toString(8)}`);
    }
    if ((await resolveVigilSocPostgresPassword()) !== pw) {
      throw new Error('vigil postgres password resolve must return the persisted password');
    }
  } finally {
    if (oldXdgVigil === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldXdgVigil;
    await fs.rm(tempXdgVigil, { recursive: true, force: true });
  }
  console.log('✔ Test 12 passed: vigil-soc Postgres password generated (URL-safe, 0600, reused) via --values file; Splunk ships no default and fails closed when enabled; no dummy API key.');

  console.log('🎉 All Modules tests passed successfully!');
}

runTests().catch((err) => {
  console.error('✖ Test failed:', err);
  process.exit(1);
});
