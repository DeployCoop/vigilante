import { OpenSearchModule } from './opensearch/index.js';
import { VigilSOCModule } from './vigil-soc/index.js';
import { VigilLocalModule } from './vigil-local/index.js';
import { KCTFModule } from './kctf/index.js';
import { OpenVASModule } from './openvas/index.js';
import { WazuhModule } from './wazuh/index.js';
import { FlamingoModule } from './flamingo/index.js';
import { FalcoModule } from './falco/index.js';
import { SuricataModule } from './suricata/index.js';
import { ZeekModule } from './zeek/index.js';
import { ZAPModule } from './zap/index.js';
import { BloodHoundModule } from './bloodhound/index.js';
import { RedAiRangeModule } from './redairange/index.js';
import { OpenCtiModule } from './opencti/index.js';
import { ArtexModule } from './artex/index.js';

export class ModuleRegistry {
  constructor() {
    this.modules = new Map();
    this.registerDefaultModules();
  }

  registerDefaultModules() {
    this.register(new OpenSearchModule());
    this.register(new VigilSOCModule());
    this.register(new VigilLocalModule());
    this.register(new KCTFModule());
    this.register(new OpenVASModule());
    this.register(new WazuhModule());
    this.register(new FlamingoModule());
    this.register(new FalcoModule());
    this.register(new SuricataModule());
    this.register(new ZeekModule());
    this.register(new ZAPModule());
    this.register(new BloodHoundModule());
    this.register(new RedAiRangeModule());
    this.register(new OpenCtiModule());
    this.register(new ArtexModule());
  }

  /**
   * Register a module instance
   * @param {import('./base.js').BaseModule} moduleInstance
   */
  register(moduleInstance) {
    if (!moduleInstance.id) {
      throw new Error('Cannot register module without an id');
    }
    this.modules.set(moduleInstance.id, moduleInstance);
  }

  /**
   * Get a module by ID
   * @param {string} id
   */
  get(id) {
    return this.modules.get(id);
  }

  /**
   * Get all registered modules
   */
  getAll() {
    return Array.from(this.modules.values());
  }

  /**
   * Get all registered module IDs
   */
  getIds() {
    return Array.from(this.modules.keys());
  }

  /**
   * Resolve modules by IDs and compute dependency installation order
   * @param {string[]} requestedIds
   */
  resolveModules(requestedIds) {
    const resolved = [];
    const visited = new Set();
    const visiting = new Set();

    const resolve = (id) => {
      if (visiting.has(id)) {
        throw new Error(`Circular dependency detected involving module: ${id}`);
      }
      if (visited.has(id)) return;

      const mod = this.get(id);
      if (!mod) {
        throw new Error(`Module '${id}' is not registered.`);
      }

      visiting.add(id);

      for (const depId of mod.dependencies || []) {
        resolve(depId);
      }

      visiting.delete(id);
      visited.add(id);
      resolved.push(mod);
    };

    for (const id of requestedIds) {
      resolve(id);
    }

    return resolved;
  }

  /**
   * Uninstall a specific module from a cluster namespace
   */
  /**
   * Collect the live status of every registered module. One module's
   * failure is reported as that module's error status instead of
   * failing the whole collection.
   * @param {string} [clusterName='vigilante-dev']
   * @param {string} [domain='vigilante.local']
   * @returns {Promise<Array<{ id: string, name: string, installed: boolean, status: string, details?: any }>>}
   */
  async getModuleStatuses(clusterName = 'vigilante-dev', domain = 'vigilante.local', providerOrOptions = null) {
    // AB-15/CDE-9: provider threads to every status call; a failed
    // status is Unknown (installed:null), never installed:false.
    const provider = typeof providerOrOptions === 'string'
      ? providerOrOptions
      : providerOrOptions?.provider || null;
    const namespace = typeof providerOrOptions === 'object' ? providerOrOptions?.namespace : undefined;
    const statuses = [];
    for (const mod of this.getAll()) {
      try {
        statuses.push(await mod.status({ clusterName, domain, provider, namespace, options: { provider } }));
      } catch (err) {
        statuses.push({
          id: mod.id,
          name: mod.name,
          installed: null,
          status: 'Unknown',
          details: err.message
        });
      }
    }
    return statuses;
  }

  async uninstallModule({
    moduleId,
    namespace = 'default',
    clusterName = 'vigilante-dev',
    deleteNamespace = false,
    provider = null,
    options = {},
    onLog = null
  }) {
    provider = provider || options?.provider || null;
    const mod = this.get(moduleId);
    if (!mod) {
      throw new Error(`Module '${moduleId}' is not registered.`);
    }

    if (onLog) {
      onLog(`[registry] Triggering uninstallation for module '${mod.name}' (${moduleId}) in namespace '${namespace}'...`);
    }

    const result = await mod.uninstall({
      clusterName,
      namespace,
      deleteNamespace,
      provider,
      options: { ...options, provider },
      onLog
    });
    if (result && result.success === false) {
      const err = new Error(`Uninstall of module '${moduleId}' incomplete: ${(result.errors || []).join('; ')}`);
      err.result = result;
      throw err;
    }
    return {
      success: true,
      moduleId,
      name: mod.name,
      namespace,
      clusterName,
      uninstalled: true,
      result: result || null
    };
  }

  /**
   * Reset and cleanly reinstall a specific module in-place
   */
  async resetModule({
    moduleId,
    domain = 'vigilante.local',
    namespace = 'default',
    clusterName = 'vigilante-dev',
    certPath = null,
    keyPath = null,
    provider = null,
    options = {},
    onLog = null
  }) {
    // AB-15: provider threads through BOTH reset phases.
    provider = provider || options?.provider || null;
    options = { ...options, provider };
    const mod = this.get(moduleId);
    if (!mod) {
      throw new Error(`Module '${moduleId}' is not registered.`);
    }

    if (onLog) {
      onLog(`[registry] Resetting module '${mod.name}' (${moduleId}) in namespace '${namespace}'...`);
      onLog(`[registry] Phase 1/2: Uninstalling existing resources...`);
    }

    // Phase 1: Clean uninstall (preserving namespace). A failed uninstall
    // throws here instead of reinstalling over a half-removed module (V03).
    const uninstallResult = await mod.uninstall({
      clusterName,
      namespace,
      deleteNamespace: false,
      provider,
      options,
      onLog
    });
    if (uninstallResult && uninstallResult.success === false) {
      throw new Error(`Reset aborted: uninstall of '${moduleId}' incomplete`);
    }

    if (onLog) {
      onLog(`[registry] Phase 2/2: Reinstalling clean instance of '${mod.name}'...`);
    }

    // Phase 2: Fresh install
    const installResult = await mod.install({
      domain,
      certPath,
      keyPath,
      clusterName,
      namespace,
      provider,
      onLog,
      options
    });
    if (installResult && installResult.success === false) {
      throw new Error(`Reset incomplete: reinstall of '${moduleId}' reported failure`);
    }

    return {
      success: true,
      moduleId,
      name: mod.name,
      namespace,
      clusterName,
      reset: true
    };
  }
}

export const globalModuleRegistry = new ModuleRegistry();
