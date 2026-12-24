import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Box, Text, useApp, useInput } from 'ink';
import { Header } from './Header.js';
import { TaskRunner } from './TaskRunner.js';
import { SelectModules } from './SelectModules.js';
import { StatusDashboard } from './StatusDashboard.js';
import { ThreatSimView } from './ThreatSimView.js';
import { ValuesView } from './ValuesView.js';
import { ModulesView } from './ModulesView.js';
import { PodsView } from './PodsView.js';
import { DataCollectionView } from './DataCollectionView.js';
import { NmapVisualizerView } from './NmapVisualizerView.js';
import { InstancesView } from './InstancesView.js';
import { LLMView } from './LLMView.js';
import { OpenVASView } from './OpenVASView.js';
import { KCTFView } from './KCTFView.js';
import { OOBScanView } from './OOBScanView.js';
import { VulnView } from './VulnView.js';
import { BattleStationView } from './BattleStationView.js';
import { KspmView } from './KspmView.js';
import { AuditView } from './AuditView.js';
import { DeceptionView } from './DeceptionView.js';
import { PurpleTeamView } from './PurpleTeamView.js';
import { ForensicsView } from './ForensicsView.js';
import { LineageView } from './LineageView.js';
import { CloudSecView } from './CloudSecView.js';
import { TimelineView } from './TimelineView.js';
import { SnifferView } from './SnifferView.js';
import { CommandPalette } from './CommandPalette.js';
import { NavHub } from './NavHub.js';
import { MenuBar } from './MenuBar.js';
import { ClipboardProvider, ToastBanner, useClipboard } from './ClipboardManager.js';
import { ThemeProvider } from './theme.js';
import { logger } from '../utils/logger.js';
import { enterAlternateScreen, leaveAlternateScreen, setupTerminalLifecycle } from '../utils/terminal.js';

import { checkPrereqs } from '../engine/prereqs.js';
import { setupCertificates, checkCertificates } from '../engine/certs.js';
import { createCluster, deleteCluster, createK3dCluster, deleteK3dCluster, getClusterInfo } from '../engine/cluster.js';
import { ensureNamespace } from '../engine/k8s.js';
import { checkHosts, syncHosts, removeHosts } from '../engine/hosts.js';
import { exportStarterValues, listChartValues } from '../engine/helm.js';
import { ensureVigilanteConfig, getVigilanteConfigFile, getVigilanteValuesDir, loadConfig } from '../engine/config.js';
import { deleteInstance, recordNamespaceDeployment, saveInstanceMetadata } from '../engine/instances.js';
import { globalModuleRegistry } from '../modules/registry.js';
import { getOpenSearchAdminPasswordFile } from '../modules/opensearch/index.js';

const AppContent = ({
  command = 'up',
  subCommand = null,
  domain = 'vigilante.local',
  clusterName = 'vigilante-dev',
  clusterProvider = 'k3d',
  namespace: cliNamespace = null,
  selectedModules: cliSelectedModules,
  customValuesPath = null,
  customValuesDir: cliCustomValuesDir = null,
  hostsAction = 'sync',
  ip = '127.0.0.1',
  deleteNamespace = false,
  nonInteractive = false,
  skipPrereqs = false,
  initialScenario = null,
  initialPlaybook = null,
  runAllScenarios = false
}) => {
  const { exit } = useApp();
  const { copiedToast, copyPane, registerPanes } = useClipboard();
  const [targetNamespace, setTargetNamespace] = useState(cliNamespace || 'default');
  const [previousViewState, setPreviousViewState] = useState('DASHBOARD');
  const [viewState, setViewState] = useState(() => {
    if (command === 'menu' || command === 'hub') return 'MENU';
    if (command === 'ai' || command === 'ask' || command === 'analyst' || command === 'llm') return 'AI_ANALYST';
    if (command === 'vuln' || command === 'threat' || command === 'dossier') return 'VULN';
    if (command === 'openvas' || command === 'gvm') return 'OPENVAS';
    if (command === 'kctf' || command === 'ctf') return 'KCTF';
    if (command === 'oobscan' || command === 'oob') return 'OOBSCAN';
    if (command === 'battlestation' || command === 'bs' || command === 'live' || command === 'battle') return 'BATTLESTATION';
    if (command === 'kspm' || command === 'cis' || command === 'posture') return 'KSPM';
    if (command === 'audit') return 'AUDIT';
    if (command === 'canary' || command === 'deception') return 'CANARY';
    if (command === 'purple' || command === 'purpleteam' || command === 'wargame') return 'PURPLE';
    if (command === 'forensics' || command === 'carve') return 'FORENSICS';
    if (command === 'lineage' || command === 'tree') return 'LINEAGE';
    if (command === 'cloudsec' || command === 'cspm' || command === 'ciem') return 'CLOUDSEC';
    if (command === 'timeline' || command === 'dag') return 'TIMELINE';
    if (command === 'sniffer' || command === 'pcap' || command === 'sniff') return 'SNIFFER';
    if (command === 'up' && !cliSelectedModules && !nonInteractive) return 'SELECT_MODULES';
    return 'RUNNING';
  });
  const [isPaletteOpen, setIsPaletteOpen] = useState(false);
  const [chosenModules, setChosenModules] = useState(
    cliSelectedModules || ['vigil-soc']
  );
  const [tasks, setTasks] = useState([]);
  const [logs, setLogs] = useState([]);
  const [dashboardData, setDashboardData] = useState(null);
  const [customValuesDir, setCustomValuesDir] = useState(cliCustomValuesDir);
  const [selectedXmlPath, setSelectedXmlPath] = useState(null);
  const [openvasTargetHost, setOpenvasTargetHost] = useState(null);
  const [fatalError, setFatalError] = useState(null);
  const [isDone, setIsDone] = useState(false);
  const [activeWorkflow, setActiveWorkflow] = useState(command || 'up');

  // Register fatal error & execution logs in clipboard manager when error occurs
  useEffect(() => {
    if (fatalError) {
      registerPanes([
        {
          id: 'fatal-error',
          title: 'Fatal Error & Execution Logs',
          startRow: 1,
          endRow: 100,
          getText: () => {
            const errText = `✖ Execution Failed:\n${fatalError}`;
            const logText = logs.length > 0
              ? `\n\n=== Execution Logs ===\n` + logs.map(l => typeof l === 'string' ? l : l.message || JSON.stringify(l)).join('\n')
              : '';
            return `${errText}${logText}`;
          }
        }
      ]);
    }
  }, [fatalError, logs, registerPanes]);

  // Log application startup and setup flicker-free terminal lifecycle
  useEffect(() => {
    logger.info('APP:START', `Mounted App with command=${command}, subCommand=${subCommand}, domain=${domain}, clusterName=${clusterName}, namespace=${targetNamespace}, nonInteractive=${nonInteractive}`);
    if (!nonInteractive) {
      setupTerminalLifecycle();
    }
  }, [nonInteractive]);

  // Keyboard navigation & interactive menu shortcuts
  useInput((input, key) => {
    // Toggle Command Palette (Ctrl+P)
    if (key.ctrl && (input === 'p' || input === 'P')) {
      setIsPaletteOpen(prev => !prev);
      return;
    }

    if (isPaletteOpen) {
      return;
    }

    // Teardown confirmation (R27): while CONFIRM_DOWN is shown, only an
    // explicit 'y' destroys the cluster; Escape/n/q cancels back to the
    // previous view, and every other key is ignored.
    if (viewState === 'CONFIRM_DOWN') {
      if (input === 'y' || input === 'Y') {
        logger.info('UI:ACTION', 'User confirmed [y] -> Executing DOWN workflow');
        executeDownWorkflow();
        return;
      }
      if (key.escape || input === 'n' || input === 'N' || input === 'q' || input === 'Q') {
        logger.info('UI:ACTION', 'User cancelled cluster teardown');
        setViewState(previousViewState || 'DASHBOARD');
        return;
      }
      return;
    }

    // If inside a subview that has its own input handling, skip top-level keys except Tab
    if (viewState === 'MENU' || viewState === 'SELECT_MODULES' || viewState === 'VALUES' || viewState === 'MODULES' || viewState === 'PODS' || viewState === 'NMAP' || viewState === 'XML_VISUALIZER' || viewState === 'INSTANCES' || viewState === 'AI_ANALYST' || viewState === 'OPENVAS' || viewState === 'KCTF' || viewState === 'OOBSCAN' || viewState === 'VULN' || viewState === 'BATTLESTATION' || viewState === 'KSPM' || viewState === 'AUDIT' || viewState === 'CANARY' || viewState === 'PURPLE' || viewState === 'FORENSICS' || viewState === 'LINEAGE' || viewState === 'CLOUDSEC') {
      if (key.tab) {
        if (viewState === 'MENU') {
          setViewState(previousViewState || 'DASHBOARD');
        } else {
          setPreviousViewState(viewState);
          setViewState('MENU');
        }
      }
      return;
    }

    // [Tab] -> Toggle Operations Hub Menu
    if (key.tab) {
      setPreviousViewState(viewState);
      setViewState('MENU');
      return;
    }

    // In-flight active task: only allow exit/abort
    const isRunning = viewState === 'RUNNING' && !isDone;
    logger.debug('UI:KEY', `Key received: input="${input}", isRunning=${isRunning}, viewState=${viewState}, isDone=${isDone}`);

    if (isRunning) {
      if (key.escape || input === 'q' || input === 'Q') {
        logger.info('UI:ABORT', 'User requested abort during running task');
        exit();
      }
      return;
    }

    const keyChar = (input || '').toLowerCase();

    // Trigger Up Workflow
    if (keyChar === 'u') {
      logger.info('UI:ACTION', 'User pressed [u] -> Starting UP workflow');
      setFatalError(null);
      setIsDone(false);
      runUpWorkflow(chosenModules);
      return;
    }

    // Trigger Down (Teardown) Workflow
    if (keyChar === 'd') {
      logger.info('UI:ACTION', 'User pressed [d] -> Starting DOWN workflow');
      setFatalError(null);
      setIsDone(false);
      runDownWorkflow();
      return;
    }

    // Trigger Status Dashboard Workflow
    if (keyChar === 's') {
      logger.info('UI:ACTION', 'User pressed [s] -> Starting STATUS workflow');
      setFatalError(null);
      setIsDone(false);
      runStatusWorkflow();
      return;
    }

    // Trigger Threat Simulation
    if (keyChar === 't') {
      logger.info('UI:ACTION', 'User pressed [t] -> Switching to THREAT_SIM view');
      setFatalError(null);
      setViewState('THREAT_SIM');
      return;
    }

    // Trigger Hosts (DNS) Workflow
    if (keyChar === 'h') {
      logger.info('UI:ACTION', 'User pressed [h] -> Starting HOSTR workflow');
      setFatalError(null);
      setIsDone(false);
      runHostsWorkflow();
      return;
    }

    // Trigger Values (Helm) Workflow
    if (keyChar === 'v') {
      logger.info('UI:ACTION', 'User pressed [v] -> Switching to VALUES view');
      setFatalError(null);
      setViewState('VALUES');
      return;
    }

    // Trigger Modules List Workflow
    if (keyChar === 'm') {
      logger.info('UI:ACTION', 'User pressed [m] -> Switching to MODULES view');
      setFatalError(null);
      setViewState('MODULES');
      return;
    }

    // Trigger Live Pods Monitor
    if (keyChar === 'p') {
      logger.info('UI:ACTION', 'User pressed [p] -> Switching to PODS view');
      setFatalError(null);
      setViewState('PODS');
      return;
    }

    // Trigger Nmap Data Collection
    if (keyChar === 'n') {
      logger.info('UI:ACTION', 'User pressed [n] -> Switching to NMAP view');
      setFatalError(null);
      setViewState('NMAP');
      return;
    }

    // Trigger Nmap XML Topology Visualizer
    if (keyChar === 'x') {
      logger.info('UI:ACTION', 'User pressed [x] -> Switching to XML_VISUALIZER view');
      setFatalError(null);
      setViewState('XML_VISUALIZER');
      return;
    }

    // Trigger AI Security & Forensics Analyst (LLM)
    if (keyChar === 'a') {
      logger.info('UI:ACTION', 'User pressed [a] -> Switching to AI_ANALYST view');
      setFatalError(null);
      setViewState('AI_ANALYST');
      return;
    }

    // Trigger OpenVAS / Greenbone Vulnerability Scanner
    if (keyChar === 'o') {
      logger.info('UI:ACTION', 'User pressed [o] -> Switching to OPENVAS view');
      setFatalError(null);
      setViewState('OPENVAS');
      return;
    }

    // Trigger kCTF Cyber Range & Challenges
    if (keyChar === 'f') {
      logger.info('UI:ACTION', 'User pressed [f] -> Switching to KCTF view');
      setFatalError(null);
      setViewState('KCTF');
      return;
    }

    // Trigger OOBscan BMC Hardware Audit
    if (keyChar === 'b') {
      logger.info('UI:ACTION', 'User pressed [b] -> Switching to OOBSCAN view');
      setFatalError(null);
      setViewState('OOBSCAN');
      return;
    }

    // Trigger Battle Station View
    if (keyChar === 'l') {
      logger.info('UI:ACTION', 'User pressed [l] -> Switching to BATTLESTATION view');
      setFatalError(null);
      setViewState('BATTLESTATION');
      return;
    }

    // Trigger KSPM View
    if (keyChar === 'k') {
      logger.info('UI:ACTION', 'User pressed [k] -> Switching to KSPM view');
      setFatalError(null);
      setViewState('KSPM');
      return;
    }

    // Trigger Shift-Left Audit View
    if (keyChar === 'g') {
      logger.info('UI:ACTION', 'User pressed [g] -> Switching to AUDIT view');
      setFatalError(null);
      setViewState('AUDIT');
      return;
    }

    // Trigger Autonomous Deception View
    if (keyChar === 'y') {
      logger.info('UI:ACTION', 'User pressed [y] -> Switching to CANARY view');
      setFatalError(null);
      setViewState('CANARY');
      return;
    }

    // Trigger Purple Team Arena View
    if (keyChar === 'w') {
      logger.info('UI:ACTION', 'User pressed [w] -> Switching to PURPLE view');
      setFatalError(null);
      setViewState('PURPLE');
      return;
    }

    // Trigger PCAP Forensics View
    if (keyChar === 'z') {
      logger.info('UI:ACTION', 'User pressed [z] -> Switching to FORENSICS view');
      setFatalError(null);
      setViewState('FORENSICS');
      return;
    }

    // Trigger eBPF Process Lineage View
    if (keyChar === 'e') {
      logger.info('UI:ACTION', 'User pressed [e] -> Switching to LINEAGE view');
      setFatalError(null);
      setViewState('LINEAGE');
      return;
    }

    // Trigger Multi-Cloud Identity & CSPM View
    if (keyChar === 'c') {
      logger.info('UI:ACTION', 'User pressed [c] -> Switching to CLOUDSEC view');
      setFatalError(null);
      setViewState('CLOUDSEC');
      return;
    }

    // Exit / Return to Dashboard
    if (keyChar === 'q' || key.escape || (isDone && key.return)) {
      if (viewState === 'THREAT_SIM' && dashboardData) {
        logger.info('UI:ACTION', 'User pressed [q/Esc] from THREAT_SIM -> Returning to DASHBOARD');
        setViewState('DASHBOARD');
      } else {
        logger.info('UI:ACTION', 'User pressed [q/Esc/Enter] -> Exiting');
        exit();
      }
    }
  });

  // Batched log updates (40ms / 25fps flush) to prevent terminal render storms during rapid command outputs
  const pendingLogsRef = useRef([]);
  const logFlushTimeoutRef = useRef(null);

  const flushLogs = useCallback(() => {
    if (pendingLogsRef.current.length > 0) {
      const toAppend = [...pendingLogsRef.current];
      pendingLogsRef.current = [];
      setLogs((prev) => [...prev, ...toAppend]);
    }
    logFlushTimeoutRef.current = null;
  }, []);

  const addLog = useCallback((message) => {
    const text = typeof message === 'string' ? message : JSON.stringify(message);
    logger.debug('TASK:LOG', text);
    pendingLogsRef.current.push(text);
    if (!logFlushTimeoutRef.current) {
      logFlushTimeoutRef.current = setTimeout(flushLogs, 40);
    }
  }, [flushLogs]);

  // Clean up flush timeout on unmount
  useEffect(() => {
    return () => {
      if (logFlushTimeoutRef.current) {
        clearTimeout(logFlushTimeoutRef.current);
      }
    };
  }, []);

  // Auto-exit if non-interactive and finished. Pending batched logs are
  // flushed first — previously the exit won the race against the 40ms log
  // flush, so output that exists only as logs (e.g. `config path`) never
  // rendered. A fatal error sets exit code 1 before exiting: previously
  // every Ink-rendered command exited 0, so failures and unknown commands
  // were invisible to scripts and CI.
  useEffect(() => {
    if (nonInteractive && isDone) {
      flushLogs();
      const timer = setTimeout(() => {
        if (fatalError) {
          process.exitCode = 1;
        }
        exit();
      }, 75);
      return () => clearTimeout(timer);
    }
  }, [nonInteractive, isDone, fatalError, flushLogs, exit]);

  const updateTask = (id, updates) => {
    logger.debug('TASK:UPDATE', `Task '${id}' -> ${JSON.stringify(updates)}`);
    setTasks((prev) =>
      prev.map((t) => (t.id === id ? { ...t, ...updates } : t))
    );
  };

  // -------------------------------------------------------------
  // Command: UP
  // -------------------------------------------------------------
  const runUpWorkflow = async (modulesToInstall, customNs = null) => {
    const activeNs = customNs || targetNamespace || 'default';
    if (activeNs !== targetNamespace) {
      setTargetNamespace(activeNs);
    }
    logger.info('WORKFLOW:UP', `Starting UP workflow in namespace '${activeNs}' with modules: ${JSON.stringify(modulesToInstall)}`);
    setActiveWorkflow('up');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    const initialTasks = [
      { id: 'prereqs', label: 'Verify system prerequisites (Docker, k3d, mkcert, kubectl, Helm)', status: 'pending' },
      { id: 'certs', label: `Generate local TLS certificates for ${domain} (*.${domain})`, status: 'pending' },
      { id: 'hosts', label: `Sync local domain mappings in /etc/hosts (*.${domain})`, status: 'pending' },
      { id: 'cluster', label: `Orchestrate k3d cluster '${clusterName}' with Ingress bindings`, status: 'pending' },
      ...modulesToInstall.map((mId) => {
        const mod = globalModuleRegistry.get(mId);
        return {
          id: `mod-${mId}`,
          label: `Deploy security package: ${mod ? mod.name : mId}`,
          status: 'pending'
        };
      })
    ];
    setTasks(initialTasks);

    try {
      // Step 1: Prereqs
      if (!skipPrereqs) {
        updateTask('prereqs', { status: 'running' });
        addLog(`Checking prerequisites for ${clusterProvider.toUpperCase()}...`);
        const prereqResults = await checkPrereqs({ provider: clusterProvider });
        if (!prereqResults.ready) {
          const missingNames = prereqResults.missing.map(m => m.name).join(', ');
          const errDetail = prereqResults.missing.map(m => `• ${m.name}: ${m.error || m.installHint}`).join('\n');
          updateTask('prereqs', { status: 'error', error: `Missing prerequisites: ${missingNames}` });
          addLog(`\nMissing required tools:\n${errDetail}`);
          throw new Error(`Prerequisites check failed. Please install missing tools and try again.`);
        }
        updateTask('prereqs', { status: 'done' });
      } else {
        updateTask('prereqs', { status: 'done', detail: 'Skipped via flag' });
      }

      // Step 2: Certs
      updateTask('certs', { status: 'running' });
      addLog(`Setting up local CA and generating TLS certificates for *.${domain} in instance directory...`);
      const certs = await setupCertificates(domain, { clusterName, instanceName: clusterName });
      addLog(`Certificates generated:\n  Cert: ${certs.certPath}\n  Key:  ${certs.keyPath}`);
      updateTask('certs', { status: 'done' });

      // Step 3: Local Hosts (hostr)
      const cfg = loadConfig();
      const hostrSyncEnabled = cfg.hostr?.enabled !== false && cfg.hostr?.autoSyncOnUp !== false;

      updateTask('hosts', { status: 'running' });
      if (hostrSyncEnabled) {
        addLog(`Configuring local DNS mappings in /etc/hosts for *.${domain}...`);
        try {
          await syncHosts({
            domain,
            ip,
            onLog: (msg) => addLog(msg)
          });
          updateTask('hosts', { status: 'done' });
        } catch (hostsErr) {
          updateTask('hosts', { status: 'done', detail: 'Warning: skipped (requires sudo)' });
          addLog(`[hostr] Notice: Unable to auto-update /etc/hosts (${hostsErr.message}). Run 'vigilante hostr' or update manually.`);
        }
      } else {
        updateTask('hosts', { status: 'done', detail: 'Skipped (disabled in config.yaml)' });
        addLog(`[hostr] Automatic /etc/hosts sync is disabled in config.yaml. Press [h] to sync manually anytime.`);
      }

      // Step 4: Cluster
      updateTask('cluster', { status: 'running' });
      addLog(`Initializing ${clusterProvider.toUpperCase()} cluster target '${clusterName}'...`);
      const httpPort = cfg.defaults?.httpPort;
      const httpsPort = cfg.defaults?.httpsPort;
      const clusterResult = await createCluster(clusterName, {
        provider: clusterProvider,
        httpPort,
        httpsPort,
        onLog: (msg) => addLog(msg)
      });
      if (clusterResult?.status === 'not_ready') {
        // M1: createCluster reports not_ready instead of claiming ready.
        // Abort like a failed prereq step — module installs onto a cluster
        // whose API server never became ready would only cascade errors.
        const reason = clusterResult.reason || 'Cluster did not become ready';
        updateTask('cluster', { status: 'error', error: reason });
        addLog(`[cluster] Cluster '${clusterName}' did not become ready: ${reason}. Check the cluster and re-run.`);
        throw new Error(`Cluster '${clusterName}' did not become ready: ${reason}`);
      }
      updateTask('cluster', { status: 'done' });

      // Step 5: Modules
      addLog(`Ensuring target Kubernetes namespace '${activeNs}' exists...`);
      await ensureNamespace(activeNs, { onLog: (msg) => addLog(msg) });

      const resolvedModules = globalModuleRegistry.resolveModules(modulesToInstall);
      for (const mod of resolvedModules) {
        const taskId = `mod-${mod.id}`;
        updateTask(taskId, { status: 'running' });
        addLog(`Installing module ${mod.name} into namespace '${activeNs}'...`);
        await mod.install({
          domain,
          certPath: certs.certPath,
          keyPath: certs.keyPath,
          clusterName,
          namespace: activeNs,
          onLog: (msg) => addLog(msg),
          options: {
            customValuesPath,
            customValuesDir
          }
        });
        updateTask(taskId, { status: 'done' });
      }

      addLog('All components provisioned successfully! Loading environment status...');
      const prereqs = await checkPrereqs({ provider: clusterProvider });
      const cluster = await getClusterInfo(clusterName, clusterProvider);
      const hosts = await checkHosts({ domain, ip });
      const allModules = globalModuleRegistry.getAll();
      const modulesStatus = await Promise.all(
        allModules.map(async (m) => {
          return await m.status({ domain, clusterName, namespace: activeNs });
        })
      );

      setDashboardData({
        prereqs,
        cluster,
        certs,
        hosts,
        modules: modulesStatus,
        domain
      });

      // Save instance & namespace deployment metadata. The effective
      // ingress ports are persisted at instance level so listInstances /
      // InstancesView report the real bindings (previously nothing ever
      // wrote them and every instance displayed the 80/443 fallbacks).
      await recordNamespaceDeployment(clusterName, activeNs, modulesToInstall, {
        domain,
        ip,
        provider: clusterProvider
      });
      await saveInstanceMetadata(clusterName, {
        domain,
        ip,
        provider: clusterProvider
      });
      await saveInstanceMetadata(clusterName, {
        httpPort: httpPort ?? 80,
        httpsPort: httpsPort ?? 443
      });

      setIsDone(true);
      setViewState('DASHBOARD');
    } catch (err) {
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: DOWN (confirmation-gated)
  // -------------------------------------------------------------
  // R27: a single stray 'd' keypress used to destroy the cluster with no
  // confirmation. runDownWorkflow is the single choke point for every
  // teardown entry (the 'd' key, Command Palette DOWN, NavHub DOWN, and
  // the interactive `vigilante down` bootstrap), so the confirm gate lives
  // here. Scripted/non-interactive use skips the gate and proceeds
  // directly — otherwise it would hang waiting for a keypress that never
  // comes. The actual teardown body is executeDownWorkflow below.
  const runDownWorkflow = () => {
    if (nonInteractive) {
      executeDownWorkflow();
      return;
    }
    logger.info('WORKFLOW:DOWN', `Teardown of cluster '${clusterName}' requires confirmation`);
    setPreviousViewState(viewState);
    setViewState('CONFIRM_DOWN');
  };

  const executeDownWorkflow = async () => {
    logger.info('WORKFLOW:DOWN', `Starting DOWN teardown workflow for cluster '${clusterName}'`);
    setActiveWorkflow('down');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    setTasks([
      { id: 'down', label: `Tearing down ${clusterProvider.toUpperCase()} cluster '${clusterName}'`, status: 'running' },
      { id: 'hosts', label: `Clean up /etc/hosts domain mappings`, status: 'pending' },
      { id: 'instance', label: `Remove local instance state and certificates`, status: 'pending' }
    ]);

    try {
      addLog(`Destroying ${clusterProvider.toUpperCase()} cluster '${clusterName}'...`);
      const res = await deleteCluster(clusterName, {
        provider: clusterProvider,
        onLog: (msg) => addLog(msg)
      });
      // Only 'deleted' means something was actually destroyed — the
      // old code logged success for every status, so a k3s target that
      // was never there (or was left running) read as destroyed.
      if (res.status === 'not_found') {
        addLog(`Cluster '${clusterName}' was not found.`);
      } else if (res.status === 'deleted') {
        addLog(`Cluster '${clusterName}' destroyed successfully.`);
      } else {
        addLog(`Cluster '${clusterName}' was not destroyed (status: ${res.status}).`);
      }
      updateTask('down', { status: 'done' });

      const cfg = loadConfig();
      const hostrCleanEnabled = cfg.hostr?.enabled !== false && cfg.hostr?.autoCleanOnDown !== false;

      updateTask('hosts', { status: 'running' });
      if (hostrCleanEnabled) {
        addLog(`Cleaning up /etc/hosts managed domain mappings...`);
        try {
          await removeHosts({ domain: cfg.defaults?.domain, onLog: (msg) => addLog(msg) });
          updateTask('hosts', { status: 'done' });
        } catch {
          updateTask('hosts', { status: 'done', detail: 'Skipped' });
        }
      } else {
        updateTask('hosts', { status: 'done', detail: 'Skipped (disabled in config.yaml)' });
        addLog(`[hostr] Automatic /etc/hosts cleanup is disabled in config.yaml.`);
      }

      // The cluster is already gone at this point; remove its local state
      // (instance.json, generated values, logs, and the mkcert certificate
      // and private key) so `down` does not leave a stale instance or TLS
      // key behind. deleteCluster stays false to avoid a second deletion.
      updateTask('instance', { status: 'running' });
      const instanceResult = await deleteInstance(clusterName, {
        deleteCluster: false,
        onLog: (msg) => addLog(msg)
      });
      if (!instanceResult.success) {
        const error = instanceResult.error || `Could not remove local state for instance '${clusterName}'`;
        updateTask('instance', { status: 'error', error });
        setFatalError(error);
        setIsDone(true);
        return;
      }
      updateTask('instance', { status: 'done' });

      addLog('Environment torn down successfully.');
      setIsDone(true);
    } catch (err) {
      updateTask('down', { status: 'error', error: err.message });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: STATUS
  // -------------------------------------------------------------
  const runStatusWorkflow = async () => {
    logger.info('WORKFLOW:STATUS', `Starting STATUS workflow for domain '${domain}'`);
    setActiveWorkflow('status');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    setTasks([
      { id: 'status', label: 'Inspecting local environment status', status: 'running' }
    ]);

    try {
      addLog('Gathering prerequisite checks, cluster status, and module health...');
      const prereqs = await checkPrereqs({ provider: clusterProvider });
      const cluster = await getClusterInfo(clusterName, clusterProvider);
      const certs = await checkCertificates(domain, { clusterName, instanceName: clusterName });
      const hosts = await checkHosts({ domain, ip });

      const allModules = globalModuleRegistry.getAll();
      const modulesStatus = await Promise.all(
        allModules.map(async (mod) => {
          return await mod.status({ domain, clusterName, namespace: targetNamespace });
        })
      );

      setDashboardData({
        prereqs,
        cluster,
        certs,
        hosts,
        modules: modulesStatus,
        domain
      });

      updateTask('status', { status: 'done' });
      setViewState('DASHBOARD');
      setIsDone(true);
    } catch (err) {
      updateTask('status', { status: 'error', error: err.message });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: APPLY MODULES (Incremental Install / Uninstall)
  // -------------------------------------------------------------
  const runApplyModulesWorkflow = async ({ enabledIds, toInstall = [], toUninstall = [], namespace: customNs = null }) => {
    const activeNs = customNs || targetNamespace || 'default';
    if (activeNs !== targetNamespace) {
      setTargetNamespace(activeNs);
    }
    logger.info('WORKFLOW:APPLY_MODULES', `Applying module changes in namespace '${activeNs}': toInstall=[${toInstall.join(', ')}], toUninstall=[${toUninstall.join(', ')}]`);
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);

    const taskList = [];
    for (const id of toUninstall) {
      const mod = globalModuleRegistry.get(id);
      taskList.push({
        id: `uninst-${id}`,
        label: `Uninstall package: ${mod ? mod.name : id}`,
        status: 'pending'
      });
    }
    for (const id of toInstall) {
      const mod = globalModuleRegistry.get(id);
      taskList.push({
        id: `inst-${id}`,
        label: `Deploy package: ${mod ? mod.name : id}`,
        status: 'pending'
      });
    }

    setTasks(taskList);

    try {
      // 1. Uninstall disabled modules
      for (const id of toUninstall) {
        const mod = globalModuleRegistry.get(id);
        if (mod) {
          updateTask(`uninst-${id}`, { status: 'running' });
          addLog(`Uninstalling module '${mod.name}' from namespace '${activeNs}'...`);
          await mod.uninstall({
            clusterName,
            namespace: activeNs,
            onLog: (msg) => addLog(msg)
          });
          updateTask(`uninst-${id}`, { status: 'done' });
        }
      }

      // 2. Setup certs if needed for new installs
      let certs = null;
      if (toInstall.length > 0) {
        certs = await setupCertificates(domain, { clusterName, instanceName: clusterName });
        // Ensure target namespace exists before deploying new modules
        addLog(`Ensuring target Kubernetes namespace '${activeNs}' exists...`);
        await ensureNamespace(activeNs, { onLog: (msg) => addLog(msg) });
      }

      // 3. Install newly enabled modules in dependency order
      const resolved = globalModuleRegistry.resolveModules(toInstall);
      for (const mod of resolved) {
        if (toInstall.includes(mod.id)) {
          const taskId = `inst-${mod.id}`;
          updateTask(taskId, { status: 'running' });
          addLog(`Deploying security module '${mod.name}' into namespace '${activeNs}'...`);
          await mod.install({
            domain,
            certPath: certs?.certPath,
            keyPath: certs?.keyPath,
            clusterName,
            namespace: activeNs,
            onLog: (msg) => addLog(msg),
            options: {
              customValuesPath,
              customValuesDir
            }
          });
          updateTask(taskId, { status: 'done' });
        }
      }

      setChosenModules(enabledIds);

      // Refresh status dashboard data
      addLog('Refreshing environment status...');
      const allModules = globalModuleRegistry.getAll();
      const modulesStatus = await Promise.all(
        allModules.map(async (m) => {
          const st = await m.status({ domain, clusterName, namespace: activeNs });
          const endpoints = await m.getEndpoints({ domain, namespace: activeNs });
          return { ...st, endpoints };
        })
      );

      const clusterInfo = await getClusterInfo(clusterName);
      const hostsInfo = await checkHosts({ domain, ip });
      const certsInfo = await checkCertificates(domain, { clusterName, instanceName: clusterName });
      const prereqs = await checkPrereqs();

      setDashboardData({
        cluster: clusterInfo,
        hosts: hostsInfo,
        certs: certsInfo,
        prereqs,
        modules: modulesStatus,
        domain
      });

      // Save namespace deployment state
      await recordNamespaceDeployment(clusterName, activeNs, enabledIds, {
        domain,
        ip
      });

      setIsDone(true);
      setViewState('DASHBOARD');
    } catch (err) {
      logger.error('WORKFLOW:APPLY_MODULES:ERROR', err.message, err);
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: UNINSTALL MODULE (Individual Module Teardown)
  // -------------------------------------------------------------
  const runUninstallModuleWorkflow = async ({ moduleId, namespace: customNs = null, deleteNamespace: deleteNs = false }) => {
    const activeNs = customNs || targetNamespace || 'default';
    const mod = globalModuleRegistry.get(moduleId);
    const modName = mod ? mod.name : moduleId;

    logger.info('WORKFLOW:UNINSTALL_MODULE', `Uninstalling module '${moduleId}' from namespace '${activeNs}'`);
    setActiveWorkflow('uninstall');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);

    setTasks([
      {
        id: `uninst-${moduleId}`,
        label: `Uninstall package: ${modName}`,
        status: 'running'
      }
    ]);

    try {
      addLog(`Initiating uninstallation of '${modName}' from namespace '${activeNs}'...`);
      await globalModuleRegistry.uninstallModule({
        moduleId,
        namespace: activeNs,
        clusterName,
        deleteNamespace: deleteNs,
        onLog: (msg) => addLog(msg)
      });

      updateTask(`uninst-${moduleId}`, { status: 'done' });
      addLog(`✔ Successfully uninstalled '${modName}' from namespace '${activeNs}'!`);
      setIsDone(true);
      setViewState('SUCCESS');
    } catch (err) {
      logger.error('WORKFLOW:UNINSTALL_MODULE:ERROR', err.message, err);
      updateTask(`uninst-${moduleId}`, { status: 'error' });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: RESET MODULE (Clean In-Place Reinstall)
  // -------------------------------------------------------------
  const runResetModuleWorkflow = async ({ moduleId, namespace: customNs = null }) => {
    const activeNs = customNs || targetNamespace || 'default';
    const mod = globalModuleRegistry.get(moduleId);
    const modName = mod ? mod.name : moduleId;

    logger.info('WORKFLOW:RESET_MODULE', `Resetting module '${moduleId}' in namespace '${activeNs}'`);
    setActiveWorkflow('reset');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);

    setTasks([
      {
        id: `reset-uninst-${moduleId}`,
        label: `Tear down existing ${modName} resources`,
        status: 'running'
      },
      {
        id: `reset-inst-${moduleId}`,
        label: `Reinstall clean ${modName} deployment`,
        status: 'pending'
      }
    ]);

    try {
      addLog(`Resetting '${modName}' in namespace '${activeNs}'...`);
      addLog(`Phase 1/2: Uninstalling existing resources...`);
      await globalModuleRegistry.uninstallModule({
        moduleId,
        namespace: activeNs,
        clusterName,
        deleteNamespace: false,
        onLog: (msg) => addLog(msg)
      });
      updateTask(`reset-uninst-${moduleId}`, { status: 'done' });

      updateTask(`reset-inst-${moduleId}`, { status: 'running' });
      addLog(`Phase 2/2: Reinstalling clean instance of '${modName}'...`);
      const certs = await setupCertificates(domain, { clusterName, instanceName: clusterName });
      await ensureNamespace(activeNs, { onLog: (msg) => addLog(msg) });

      await globalModuleRegistry.resetModule({
        moduleId,
        domain,
        namespace: activeNs,
        clusterName,
        certPath: certs?.certPath,
        keyPath: certs?.keyPath,
        options: { customValuesPath, customValuesDir },
        onLog: (msg) => addLog(msg)
      });

      updateTask(`reset-inst-${moduleId}`, { status: 'done' });
      addLog(`✔ Successfully reset and reinstalled '${modName}' in namespace '${activeNs}'!`);
      setIsDone(true);
      setViewState('SUCCESS');
    } catch (err) {
      logger.error('WORKFLOW:RESET_MODULE:ERROR', err.message, err);
      updateTask(`reset-inst-${moduleId}`, { status: 'error' });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: MODULES (Non-interactive status report)
  // -------------------------------------------------------------
  const runModulesWorkflow = async () => {
    logger.info('WORKFLOW:MODULES', 'Starting MODULES workflow');
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    setTasks([
      { id: 'modules', label: 'Listing available security modules', status: 'running' }
    ]);

    try {
      const allModules = globalModuleRegistry.getAll();
      const modulesStatus = await Promise.all(
        allModules.map(async (mod) => {
          const st = await mod.status({ domain, clusterName, namespace: targetNamespace });
          const endpoints = await mod.getEndpoints({ domain, namespace: targetNamespace });
          return { ...st, endpoints };
        })
      );

      setDashboardData({
        modules: modulesStatus,
        domain
      });

      updateTask('modules', { status: 'done' });
      setViewState('MODULES');
      setIsDone(true);
    } catch (err) {
      updateTask('modules', { status: 'error', error: err.message });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: HOSTR / HOSTS
  // -------------------------------------------------------------
  const runHostsWorkflow = async () => {
    logger.info('WORKFLOW:HOSTR', `Starting HOSTR workflow (action=${hostsAction}, domain=${domain})`);
    const isCheck = hostsAction === 'check';
    const isRemove = hostsAction === 'remove';

    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    setTasks([
      {
        id: 'hosts',
        label: isCheck
          ? `Check /etc/hosts domain resolution status (*.${domain})`
          : isRemove
          ? `Remove local domain mappings (*.${domain}) from /etc/hosts`
          : `Sync local domain mappings (*.${domain}) in /etc/hosts`,
        status: 'running'
      }
    ]);

    try {
      if (isCheck) {
        const info = await checkHosts({ domain, ip });
        if (info.configured) {
          addLog(`✔ All required hostnames are mapped in /etc/hosts:`);
          for (const h of info.configuredHosts) {
            addLog(`  • ${ip} ${h}`);
          }
        } else {
          if (info.configuredHosts.length > 0) {
            addLog(`○ Configured hostnames: ${info.configuredHosts.join(', ')}`);
          }
          addLog(`✖ Missing hostnames: ${info.missingHosts.join(', ')}`);
          addLog(`Run 'vigilante hostr' to synchronize missing entries.`);
        }
      } else if (isRemove) {
        addLog(`Removing Vigilante managed block from /etc/hosts...`);
        const res = await removeHosts({ domain, onLog: (msg) => addLog(msg) });
        if (res.removed) {
          addLog(`✔ Removed managed hosts block from /etc/hosts.`);
        } else {
          addLog(`✔ No managed hosts block found in /etc/hosts.`);
        }
      } else {
        addLog(`Synchronizing domain hosts for *.${domain} in /etc/hosts...`);
        const res = await syncHosts({ domain, ip, onLog: (msg) => addLog(msg) });
        if (res.alreadySynced) {
          addLog(`✔ /etc/hosts already up to date for *.${domain}!`);
        } else {
          addLog(`✔ Synchronized /etc/hosts mappings: ${res.hosts.join(', ')} -> ${ip}`);
        }
      }
      updateTask('hosts', { status: 'done' });
      setIsDone(true);
    } catch (err) {
      updateTask('hosts', { status: 'error', error: err.message });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // -------------------------------------------------------------
  // Command: VALUES / CONFIG
  // -------------------------------------------------------------
  const runValuesWorkflow = async () => {
    logger.info('WORKFLOW:VALUES', `Starting VALUES/CONFIG workflow (command=${command}, subCommand=${subCommand})`);
    setViewState('RUNNING');
    setLogs([]);
    setFatalError(null);
    setIsDone(false);
    setTasks([
      {
        id: 'values',
        label: command === 'config'
          ? 'Manage global XDG configuration & themes'
          : 'Manage customizable Helm chart values.yaml configurations',
        status: 'running'
      }
    ]);

    try {
      await ensureVigilanteConfig();
      const configFile = getVigilanteConfigFile();
      const xdgValuesDir = getVigilanteValuesDir();

      if (command === 'config') {
        if (subCommand === 'path') {
          addLog(configFile);
        } else if (subCommand === 'init') {
          addLog(`✔ Initialized config file: ${configFile}`);
          addLog(`✔ Initialized XDG values directory: ${xdgValuesDir}`);
        } else {
          const cfg = loadConfig();
          addLog(`Vigilante XDG Configuration & Theming:`);
          addLog(`• Config file:        ${configFile}`);
          addLog(`• XDG Values dir:     ${xdgValuesDir}`);
          addLog(`• Active Theme:       ${cfg.theme?.name || 'default'}`);
          addLog(`• Default Domain:     ${cfg.defaults?.domain || 'vigilante.local'}`);
          addLog(`• Default Cluster:    ${cfg.defaults?.clusterName || 'vigilante-dev'}`);
          addLog('');
          addLog(`To edit your config in $EDITOR, launch interactive mode or run:`);
          addLog(`  $EDITOR ${configFile}`);
        }
      } else if (subCommand === 'export' || subCommand === 'dump' || subCommand === 'init') {
        const targetDir = customValuesDir || './values';
        addLog(`Exporting editable starter values.yaml templates to '${targetDir}'...`);
        const exported = await exportStarterValues({
          targetDir,
          onLog: (msg) => addLog(msg)
        });
        addLog(`✔ Successfully exported ${exported.length} starter chart values files!`);
        addLog(`You can now customize these files in '${targetDir}' and run 'vigilante up'.`);
      } else {
        addLog('Customizable Helm chart configurations across Vigilante packages:');
        const items = await listChartValues({ customValuesDir });
        for (const item of items) {
          addLog(`• Module: ${item.moduleId} | Chart: ${item.chartName}`);
          addLog(`    Default template: ${item.defaultPath}`);
          addLog(`    XDG User path:    ${item.xdgPath || 'N/A'}`);
          if (item.userOverridePath) {
            addLog(`    ✔ Active user override: ${item.userOverridePath}`);
          } else {
            addLog(`    ○ No user override detected.`);
          }
        }
      }
      updateTask('values', { status: 'done' });
      setIsDone(true);
    } catch (err) {
      updateTask('values', { status: 'error', error: err.message });
      setFatalError(err.message);
      setIsDone(true);
    }
  };

  // Bootstrap based on command
  useEffect(() => {
    if (command === 'menu' || command === 'hub') {
      setViewState('MENU');
    } else if (command === 'up') {
      if (viewState !== 'SELECT_MODULES') {
        runUpWorkflow(chosenModules);
      }
    } else if (command === 'down') {
      runDownWorkflow();
    } else if (command === 'status') {
      runStatusWorkflow();
    } else if (command === 'modules') {
      if (nonInteractive) {
        runModulesWorkflow();
      } else {
        setViewState('MODULES');
      }
    } else if (command === 'pods') {
      setViewState('PODS');
    } else if (command === 'nmap' || command === 'scan' || command === 'collect') {
      setViewState('NMAP');
    } else if (command === 'xml' || command === 'visualizer' || command === 'netmap' || command === 'map' || command === 'nasty') {
      setViewState('XML_VISUALIZER');
    } else if (command === 'threat-sim') {
      setViewState('THREAT_SIM');
    } else if (command === 'instances' || command === 'instance') {
      setViewState('INSTANCES');
    } else if (command === 'hosts' || command === 'hostr') {
      runHostsWorkflow();
    } else if (command === 'values' || command === 'config') {
      if (subCommand === 'export' || subCommand === 'dump' || nonInteractive) {
        runValuesWorkflow();
      } else {
        setViewState('VALUES');
      }
    } else if (command === 'kctf' || command === 'ctf') {
      setViewState('KCTF');
    } else if (command === 'oobscan' || command === 'oob') {
      setViewState('OOBSCAN');
    } else if (command === 'uninstall' || (command === 'modules' && subCommand === 'uninstall')) {
      const targetMod = (cliSelectedModules && cliSelectedModules[0]) || 'vigil-soc';
      runUninstallModuleWorkflow({ moduleId: targetMod, namespace: targetNamespace, deleteNamespace: Boolean(deleteNamespace) });
    } else if (command === 'reset' || (command === 'modules' && subCommand === 'reset')) {
      const targetMod = (cliSelectedModules && cliSelectedModules[0]) || 'vigil-soc';
      runResetModuleWorkflow({ moduleId: targetMod, namespace: targetNamespace });
    } else if (
      // Documented commands that map straight to a view (see the viewState
      // initializer above): the view is already selected and there is no
      // workflow to run. These previously fell through to the unknown-command
      // else and rendered a false "Unknown command" fatal error — and in
      // non-interactive mode cut the session short. In non-interactive mode
      // there is no user to interact with the view, so mark the command done
      // after its frame renders instead.
      [
        'ai', 'ask', 'analyst', 'llm',
        'vuln', 'threat', 'dossier',
        'openvas', 'gvm',
        'battlestation', 'bs', 'live', 'battle',
        'kspm', 'cis', 'posture', 'audit',
        'canary', 'deception',
        'purple', 'purpleteam', 'wargame',
        'forensics', 'carve',
        'lineage', 'tree',
        'cloudsec', 'cspm', 'ciem',
        'timeline', 'dag',
        'sniffer', 'pcap', 'sniff'
      ].includes(command)
    ) {
      if (nonInteractive) {
        setIsDone(true);
      }
    } else {
      setFatalError(`Unknown command: ${command}`);
      setIsDone(true);
    }
  }, []);

  return React.createElement(
    Box,
    { flexDirection: 'column', padding: 1 },
    React.createElement(Header, { command, domain, namespace: targetNamespace }),

    // Command Palette Modal Overlay
    React.createElement(CommandPalette, {
      isOpen: isPaletteOpen,
      onSelect: (action) => {
        setIsPaletteOpen(false);
        setFatalError(null);
        if (action === 'UP') {
          setViewState('SELECT_MODULES');
        } else if (action === 'DOWN') {
          runDownWorkflow();
        } else if (action === 'DASHBOARD') {
          if (dashboardData) setViewState('DASHBOARD');
          else runStatusWorkflow();
        } else if (action === 'SYNC_CTI') {
          import('../engine/cti.js').then(({ updateSuricataRules }) => {
            updateSuricataRules().catch(() => {});
          });
          setViewState('BATTLESTATION');
        } else {
          setViewState(action);
        }
      },
      onClose: () => setIsPaletteOpen(false)
    }),

    // State 0: Overall Operations Hub & Workflow Dispatcher
    viewState === 'MENU'
      ? React.createElement(NavHub, {
          clusterName,
          namespace: targetNamespace,
          domain,
          activeView: previousViewState,
          onSelect: (action) => {
            setFatalError(null);
            if (action === 'UP') {
              setViewState('SELECT_MODULES');
            } else if (action === 'MODULES') {
              setViewState('MODULES');
            } else if (action === 'VALUES') {
              setViewState('VALUES');
            } else if (action === 'INSTANCES') {
              setViewState('INSTANCES');
            } else if (action === 'DOWN') {
              runDownWorkflow();
            } else if (action === 'DASHBOARD') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else if (action === 'PODS') {
              setViewState('PODS');
            } else if (action === 'THREAT_SIM') {
              setViewState('THREAT_SIM');
            } else if (action === 'HOSTR') {
              runHostsWorkflow();
            } else if (action === 'NMAP') {
              setViewState('NMAP');
            } else if (action === 'XML_VISUALIZER') {
              setViewState('XML_VISUALIZER');
            } else if (action === 'AI_ANALYST') {
              setViewState('AI_ANALYST');
            } else if (action === 'OPENVAS') {
              setViewState('OPENVAS');
            } else if (action === 'KCTF') {
              setViewState('KCTF');
            } else if (action === 'OOBSCAN') {
              setViewState('OOBSCAN');
            } else if (action === 'VULN') {
              setViewState('VULN');
            } else if (action === 'BATTLESTATION') {
              setViewState('BATTLESTATION');
            } else if (action === 'KSPM') {
              setViewState('KSPM');
            } else if (action === 'AUDIT') {
              setViewState('AUDIT');
            } else if (action === 'CANARY') {
              setViewState('CANARY');
            } else if (action === 'PURPLE') {
              setViewState('PURPLE');
            } else if (action === 'FORENSICS') {
              setViewState('FORENSICS');
            } else if (action === 'LINEAGE') {
              setViewState('LINEAGE');
            } else if (action === 'CLOUDSEC') {
              setViewState('CLOUDSEC');
            } else if (action === 'CONFIG') {
              setViewState('VALUES');
            } else {
              setViewState('DASHBOARD');
            }
          },
          onClose: () => {
            if (dashboardData) {
              setViewState(previousViewState === 'MENU' ? 'DASHBOARD' : (previousViewState || 'DASHBOARD'));
            } else if (command === 'up') {
              setViewState('SELECT_MODULES');
            } else {
              setViewState('DASHBOARD');
            }
          }
        })
      : null,

    // State 1: Select Modules Screen
    viewState === 'SELECT_MODULES'
      ? React.createElement(SelectModules, {
          modules: globalModuleRegistry.getAll(),
          initialSelected: chosenModules,
          namespace: targetNamespace,
          onNamespaceChange: (newNs) => {
            setTargetNamespace(newNs);
          },
          onNavigate: (target) => {
            if (target === 'menu') {
              setPreviousViewState('SELECT_MODULES');
              setViewState('MENU');
            }
          },
          onConfirm: (selected, selectedNs) => {
            if (selected.length === 0) {
              setFatalError('At least one security module must be selected.');
              return;
            }
            const effectiveNs = selectedNs || targetNamespace;
            if (effectiveNs !== targetNamespace) {
              setTargetNamespace(effectiveNs);
            }
            setChosenModules(selected);
            runUpWorkflow(selected, effectiveNs);
          }
        })
      : null,

    // State 2: Running Tasks
    viewState === 'RUNNING'
      ? React.createElement(TaskRunner, {
          tasks,
          logs,
          isTeardown: activeWorkflow === 'down' || command === 'down' || activeWorkflow === 'uninstall' || command === 'uninstall',
          workflowType: activeWorkflow || command
        })
      : null,

    // State 3: Threat Simulation
    viewState === 'THREAT_SIM'
      ? React.createElement(ThreatSimView, {
          domain,
          initialScenario,
          initialPlaybook,
          runAllScenarios,
          onError: (err) => {
            setFatalError(err.message);
            setIsDone(true);
          },
          onDone: () => setIsDone(true),
          onNavigate: (target) => {
            if (target === 'menu') {
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'ai') {
              setViewState('AI');
            } else {
              setViewState('DASHBOARD');
            }
          }
        })
      : null,

    // State 4: Status Dashboard
    viewState === 'DASHBOARD' && dashboardData
      ? React.createElement(StatusDashboard, dashboardData)
      : null,

    // State 5: Interactive Modules Manager View
    viewState === 'MODULES'
      ? React.createElement(ModulesView, {
          domain,
          clusterName,
          namespace: targetNamespace,
          initialSelected: chosenModules,
          onNamespaceChange: (newNs) => {
            setTargetNamespace(newNs);
          },
          onApply: ({ enabledIds, toInstall, toUninstall, hasPendingChanges, namespace: appliedNs }) => {
            const effectiveNs = appliedNs || targetNamespace;
            if (effectiveNs !== targetNamespace) {
              setTargetNamespace(effectiveNs);
            }
            if (hasPendingChanges) {
              runApplyModulesWorkflow({ enabledIds, toInstall, toUninstall, namespace: effectiveNs });
            } else {
              runUpWorkflow(enabledIds, effectiveNs);
            }
          },
          onUninstall: ({ moduleId, namespace: uninstNs }) => {
            runUninstallModuleWorkflow({ moduleId, namespace: uninstNs, deleteNamespace: false });
          },
          onReset: ({ moduleId, namespace: resetNs }) => {
            runResetModuleWorkflow({ moduleId, namespace: resetNs });
          },
          onNavigate: (target, customPayload) => {
            if (target === 'up') {
              runUpWorkflow(customPayload || chosenModules);
            } else if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'values') {
              setViewState('VALUES');
            } else if (target === 'down') {
              runDownWorkflow();
            } else if (target === 'threat-sim') {
              setViewState('THREAT_SIM');
            } else if (target === 'hostr') {
              runHostsWorkflow();
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 6: Live Kubernetes Pods Monitor
    viewState === 'PODS'
      ? React.createElement(PodsView, {
          domain,
          clusterName,
          namespace: targetNamespace,
          onNavigate: (target) => {
            if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'up') {
              runUpWorkflow(chosenModules);
            } else if (target === 'down') {
              runDownWorkflow();
            } else if (target === 'modules') {
              setViewState('MODULES');
            } else if (target === 'values') {
              setViewState('VALUES');
            } else if (target === 'threat-sim') {
              setViewState('THREAT_SIM');
            } else if (target === 'hostr') {
              runHostsWorkflow();
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 7: Values & Chart Configuration Manager
    viewState === 'VALUES'
      ? React.createElement(ValuesView, {
          domain,
          customValuesDir,
          onNavigate: (target) => {
            if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'up') {
              runUpWorkflow(chosenModules);
            } else if (target === 'down') {
              runDownWorkflow();
            } else if (target === 'threat-sim') {
              setViewState('THREAT_SIM');
            } else if (target === 'hostr') {
              runHostsWorkflow();
            } else if (target === 'modules') {
              runModulesWorkflow();
            } else if (target === 'nmap') {
              setViewState('NMAP');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 8: Nmap Data Collection & Reconnaissance View
    viewState === 'NMAP'
      ? React.createElement(DataCollectionView, {
          domain,
          ip,
          onNavigate: (target, optArg) => {
            if (target === 'xml-visualizer') {
              setSelectedXmlPath(optArg);
              setViewState('XML_VISUALIZER');
            } else if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'up') {
              runUpWorkflow(chosenModules);
            } else if (target === 'down') {
              runDownWorkflow();
            } else if (target === 'modules') {
              setViewState('MODULES');
            } else if (target === 'values') {
              setViewState('VALUES');
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'threat-sim') {
              setViewState('THREAT_SIM');
            } else if (target === 'hostr') {
              runHostsWorkflow();
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 9: Nmap XML Network Topology Visualizer View
    viewState === 'XML_VISUALIZER'
      ? React.createElement(NmapVisualizerView, {
          initialXmlPath: selectedXmlPath,
          onNavigate: (target, optArg) => {
            if (target === 'openvas') {
              if (optArg) setOpenvasTargetHost(optArg);
              setViewState('OPENVAS');
            } else if (target === 'nmap') {
              setViewState('NMAP');
            } else if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'up') {
              runUpWorkflow(chosenModules);
            } else if (target === 'down') {
              runDownWorkflow();
            } else if (target === 'modules') {
              setViewState('MODULES');
            } else if (target === 'values') {
              setViewState('VALUES');
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'threat-sim') {
              setViewState('THREAT_SIM');
            } else if (target === 'hostr') {
              runHostsWorkflow();
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 10: Instances Manager View
    viewState === 'INSTANCES'
      ? React.createElement(InstancesView, {
          onNavigate: (target, customCluster) => {
            if (target === 'up') {
              runUpWorkflow(chosenModules);
            } else if (target === 'status') {
              runStatusWorkflow();
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 11: AI Security & Forensics Analyst View (LLM)
    viewState === 'AI_ANALYST'
      ? React.createElement(LLMView, {
          domain,
          onNavigate: (target) => {
            if (target === 'menu') {
              setPreviousViewState('AI_ANALYST');
              setViewState('MENU');
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'nmap') {
              setViewState('NMAP');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 12: OpenVAS / Greenbone Vulnerability Scanner View
    viewState === 'OPENVAS'
      ? React.createElement(OpenVASView, {
          domain,
          clusterName,
          namespace: targetNamespace === 'default' ? 'openvas' : targetNamespace,
          initialTargetHost: openvasTargetHost,
          onNavigate: (target, optArg) => {
            if (target === 'menu') {
              setPreviousViewState('OPENVAS');
              setViewState('MENU');
            } else if (target === 'nmap') {
              setViewState('NMAP');
            } else if (target === 'xml-visualizer') {
              setSelectedXmlPath(optArg);
              setViewState('XML_VISUALIZER');
            } else if (target === 'pods') {
              setViewState('PODS');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 13: kCTF Cyber Range & Challenges View
    viewState === 'KCTF'
      ? React.createElement(KCTFView, {
          domain,
          clusterName,
          namespace: targetNamespace === 'default' ? 'kctf' : targetNamespace,
          onNavigate: (target, optArg) => {
            if (target === 'menu') {
              setPreviousViewState('KCTF');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 14: OOBscan BMC & Out-of-Band Hardware Security View
    viewState === 'OOBSCAN'
      ? React.createElement(OOBScanView, {
          domain,
          ip: ip || '127.0.0.1',
          onNavigate: (target) => {
            if (target === 'HUB' || target === 'menu') {
              setPreviousViewState('OOBSCAN');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 15: Vulnerability & Threat Center (Dossiers & Brain)
    viewState === 'VULN'
      ? React.createElement(VulnView, {
          domain,
          ip: ip || '127.0.0.1',
          onNavigate: (target) => {
            if (target === 'HUB' || target === 'menu') {
              setPreviousViewState('VULN');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 16: Battle Station View
    viewState === 'BATTLESTATION'
      ? React.createElement(BattleStationView, {
          domain,
          clusterName,
          clusterProvider,
          namespace: targetNamespace,
          onNavigate: (target) => {
            if (target === 'HUB' || target === 'menu') {
              setPreviousViewState('BATTLESTATION');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 17: Kubernetes Security Posture Management View
    viewState === 'KSPM'
      ? React.createElement(KspmView, {
          clusterName,
          namespace: targetNamespace,
          onNavigate: (target) => {
            if (target === 'HUB' || target === 'menu') {
              setPreviousViewState('KSPM');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 18: Shift-Left CI/CD Audit View
    viewState === 'AUDIT'
      ? React.createElement(AuditView, {
          targetPath: '.',
          onNavigate: (target) => {
            if (target === 'HUB' || target === 'menu') {
              setPreviousViewState('AUDIT');
              setViewState('MENU');
            } else if (target === 'dashboard') {
              if (dashboardData) {
                setViewState('DASHBOARD');
              } else {
                runStatusWorkflow();
              }
            } else {
              exit();
            }
          }
        })
      : null,

    // State 19: Autonomous Deception Mesh View
    viewState === 'CANARY'
      ? React.createElement(DeceptionView, {
          onBack: () => {
            setPreviousViewState('CANARY');
            setViewState('MENU');
          }
        })
      : null,

    // State 20: Purple Team Arena View
    viewState === 'PURPLE'
      ? React.createElement(PurpleTeamView, {
          onBack: () => {
            setPreviousViewState('PURPLE');
            setViewState('MENU');
          }
        })
      : null,

    // State 21: PCAP Forensics View
    viewState === 'FORENSICS'
      ? React.createElement(ForensicsView, {
          onBack: () => {
            setPreviousViewState('FORENSICS');
            setViewState('MENU');
          }
        })
      : null,

    // State 22: Kernel eBPF Process Lineage View
    viewState === 'LINEAGE'
      ? React.createElement(LineageView, {
          onBack: () => {
            setPreviousViewState('LINEAGE');
            setViewState('MENU');
          }
        })
      : null,

    // State 23: Multi-Cloud Identity & CSPM View
    viewState === 'CLOUDSEC'
      ? React.createElement(CloudSecView, {
          onBack: () => {
            setPreviousViewState('CLOUDSEC');
            setViewState('MENU');
          }
        })
      : null,

    // State 24: Attack Timeline & Causal DAG View
    viewState === 'TIMELINE'
      ? React.createElement(TimelineView, {
          onReturn: () => {
            setPreviousViewState('TIMELINE');
            setViewState('MENU');
          }
        })
      : null,

    // State 25: Terminal Live Packet Sniffer & Dissector View
    viewState === 'SNIFFER'
      ? React.createElement(SnifferView, {
          onReturn: () => {
            setPreviousViewState('SNIFFER');
            setViewState('MENU');
          }
        })
      : null,

    // State: Teardown confirmation (R27) — shown instead of destroying
    // the cluster on a single 'd' keypress.
    viewState === 'CONFIRM_DOWN'
      ? React.createElement(
          Box,
          { flexDirection: 'column', marginTop: 1, padding: 1, borderStyle: 'round', borderColor: 'red' },
          React.createElement(
            Text,
            { bold: true, color: 'red' },
            `⚠ DESTROY CLUSTER '${clusterName}' (${clusterProvider.toUpperCase()})?`
          ),
          React.createElement(
            Text,
            { color: 'yellow' },
            'This deletes the cluster, removes the /etc/hosts domain mappings, and removes local instance state.'
          ),
          React.createElement(
            Text,
            { bold: true },
            'Press [y] to destroy the cluster — [Esc / n / q] to cancel.'
          )
        )
      : null,

    // State 7: Success View
    viewState === 'SUCCESS'
      ? React.createElement(
          Box,
          { flexDirection: 'column', marginTop: 1, padding: 1, borderStyle: 'round', borderColor: 'green' },
          React.createElement(
            Text,
            { bold: true, color: 'green' },
            '🎉 VIGILANTE ENVIRONMENT READY!'
          ),
          React.createElement(
            Box,
            { marginTop: 1, flexDirection: 'column' },
            React.createElement(
              Text,
              null,
              '• OpenSearch SIEM: ',
              React.createElement(Text, { color: 'cyan', bold: true, underline: true }, `https://siem.${domain}`)
            ),
            React.createElement(
              Text,
              { color: 'gray', marginLeft: 2 },
              'Local TLS secured by mkcert (trusted in system keychain)'
            ),
            React.createElement(
              Text,
              { color: 'yellow', marginLeft: 2 },
              `🔑 Login Credentials: admin / (generated — see ${getOpenSearchAdminPasswordFile()})`
            ),
            React.createElement(
              Box,
              { marginTop: 1, flexDirection: 'column' },
              React.createElement(
                Text,
                { color: 'yellow', bold: true },
                '⚡ Next Steps:'
              ),
              React.createElement(
                Text,
                { color: 'gray' },
                `  1. Local DNS mapped:        127.0.0.1 siem.${domain} (hostr)`
              ),
              React.createElement(
                Text,
                { color: 'gray' },
                '  2. Simulate network threats: vigilante threat-sim'
              ),
              React.createElement(
                Text,
                { color: 'gray' },
                '  3. Check status anytime:     vigilante status'
              )
            )
          )
        )
      : null,

    // Fatal Error Display
    fatalError
      ? React.createElement(
          Box,
          { flexDirection: 'column', marginTop: 1, padding: 1, borderStyle: 'round', borderColor: 'red' },
          React.createElement(
            Box,
            { justifyContent: 'space-between', marginBottom: 1 },
            React.createElement(Text, { bold: true, color: 'red' }, '✖ Execution Failed:'),
            React.createElement(Text, { color: 'yellow', dimColor: true }, '[Click pane or press c to copy error & logs]')
          ),
          React.createElement(Text, { color: 'white' }, fatalError)
        )
      : null,

    // Toast Notification Banner
    React.createElement(ToastBanner, { toast: copiedToast }),

    // Globally Context-Sensitive Action Menu & Workflow Breadcrumb Bar
    !nonInteractive
      ? React.createElement(MenuBar, {
          activeView: viewState,
          contextData: {
            isRunning: viewState === 'RUNNING' && !isDone,
            isDone,
            isTeardown: activeWorkflow === 'down' || command === 'down' || activeWorkflow === 'uninstall' || command === 'uninstall',
            workflowType: activeWorkflow || command
          }
        })
      : null
  );
};

export const App = (props) => {
  return React.createElement(
    ThemeProvider,
    { customConfig: props.theme ? { theme: { name: props.theme } } : null },
    React.createElement(
      ClipboardProvider,
      { isInteractive: !props.nonInteractive },
      React.createElement(AppContent, props)
    )
  );
};
