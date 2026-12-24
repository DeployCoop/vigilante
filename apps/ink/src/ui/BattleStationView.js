import React, { useState, useEffect, useCallback, memo } from 'react';
import { Box, Text, useInput } from 'ink';
import { PulseIndicator } from './PulseIndicator.js';
import { useTheme } from './theme.js';
import { copyToClipboard } from '../utils/clipboard.js';
import { isolatePod, blockIp, listActiveContainments } from '../engine/soar.js';
import { runAgentSocInvestigation } from '../engine/agent-soc.js';
import { renderHalfBlockHeatmap } from './canvas.js';

/**
 * Battle Station: Falco eBPF runtime events + Zeek/Suricata network
 * stream with SOAR containment actions.
 *
 * D-1: this view previously pre-seeded invented Falco/Suricata events
 * and ran a `Math.random()` "telemetry simulator" inventing CRITICAL
 * incidents (shell in payment-gateway, C2 beacon, Log4j RCE, Cobalt
 * Strike) every 3.5s under a `LIVE STREAM` header, with containment
 * and Agent-SOC actions operating on the fabricated incidents. The
 * seed events and the simulator are deleted. The view now renders
 * only caller-supplied `initialFalcoEvents` / `initialNetworkEvents`;
 * with no source supplied it shows an honest no-data-source state and
 * never claims to be live. Events flagged `synthetic: true` are
 * bannered and containment/investigation actions on them are disabled.
 *
 * D-3: containment results render the SOAR record's real
 * status/executed/note — a STAGED record is reported as staged and
 * NOT executed, never as "blocked/isolated". Pod isolation passes
 * `clusterName` + `provider` (the engine refuses ambient-context
 * containment without them), and every containment action is
 * arm-then-[y] confirmed (ModulesView/InstancesView pattern).
 */

// Socket-density grid derived only from the events actually provided.
// (The previous version added a sine-wave filler so the heatmap looked
// alive with no traffic behind it; that fabrication is gone — no
// events means an empty grid.)
function generateSocketGrid(events = []) {
  const rows = 6;
  const cols = 36;
  const grid = Array.from({ length: rows }, () => new Array(cols).fill(0));
  events.forEach((evt, idx) => {
    const r = idx % rows;
    const c = (idx * 5) % cols;
    grid[r][c] = Math.min(100, grid[r][c] + (evt.severity === 'CRITICAL' ? 80 : 40));
  });
  return grid;
}

/**
 * Render a SOAR containment record truthfully. Only an ACTIVE +
 * executed record may be reported as containment in effect; STAGED
 * means nothing was executed/applied, UNVERIFIED means applied but
 * not verified — neither is a success claim.
 */
function describeContainment(res, targetLabel) {
  const status = res?.status || 'UNKNOWN';
  const id = res?.containmentId || res?.id || 'unknown-id';
  if (status === 'ACTIVE' && res.executed === true) {
    return {
      type: 'success',
      message: `✔ ${targetLabel} containment ACTIVE (executed and verified, ID: ${id})`
    };
  }
  if (status === 'UNVERIFIED') {
    return {
      type: 'warning',
      message:
        `⚠ ${targetLabel} containment UNVERIFIED (ID: ${id}) — applied but post-apply ` +
        `verification failed; NOT claimed active. ${res.applyError || ''}`.trim()
    };
  }
  if (status === 'STAGED') {
    return {
      type: 'warning',
      message:
        `⚠ ${targetLabel} containment STAGED (ID: ${id}) — NOT executed: ` +
        `${res.note || res.applyError || 'nothing was applied.'}`
    };
  }
  return {
    type: 'warning',
    message: `⚠ ${targetLabel} containment status ${status} (ID: ${id}) — not claimed executed.`
  };
}

export const BattleStationView = memo(function BattleStationView({
  domain = 'vigilante.local',
  // No fabricated defaults: containment must name the real cluster and
  // provider, so both default to null and isolation refuses without
  // them (the SOAR engine refuses too — fail-closed at both layers).
  clusterName = null,
  provider = null,
  clusterProvider = null,
  namespace = 'default',
  onNavigate = null,
  initialFalcoEvents = null,
  initialNetworkEvents = null,
  dataSourceConnected = false
}) {
  const theme = useTheme();
  const effectiveProvider = provider || clusterProvider || null;

  // Active stream panes. Events come only from the caller; there is
  // no simulator and no seed data.
  const [activePane, setActivePane] = useState('falco'); // 'falco' | 'network'
  const [falcoEvents, setFalcoEvents] = useState(() => initialFalcoEvents || []);
  const [networkEvents, setNetworkEvents] = useState(() => initialNetworkEvents || []);
  const [falcoCursor, setFalcoCursor] = useState(0);
  const [networkCursor, setNetworkCursor] = useState(0);
  const [showHeatmap, setShowHeatmap] = useState(false);

  // Stream controls
  const [isPaused, setIsPaused] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [activeContainments, setActiveContainments] = useState([]);
  const [isInvestigating, setIsInvestigating] = useState(false);
  // Arm-then-[y] confirmation for containment (CDE-20 pattern):
  // { kind: 'isolate-pod' | 'block-ip', evt, ip? }
  const [pendingContainment, setPendingContainment] = useState(null);

  // Keep panes in sync when the caller supplies fresh event arrays.
  useEffect(() => {
    setFalcoEvents(initialFalcoEvents || []);
  }, [initialFalcoEvents]);
  useEffect(() => {
    setNetworkEvents(initialNetworkEvents || []);
  }, [initialNetworkEvents]);

  const hasFalcoSource = Array.isArray(initialFalcoEvents);
  const hasNetworkSource = Array.isArray(initialNetworkEvents);
  const hasSource = dataSourceConnected || hasFalcoSource || hasNetworkSource;
  const isSynthetic =
    falcoEvents.some((evt) => evt && evt.synthetic === true) ||
    networkEvents.some((evt) => evt && evt.synthetic === true);
  const isLive = dataSourceConnected && !isPaused && !isSynthetic;

  // Polling containments
  const refreshContainments = useCallback(async () => {
    try {
      const records = await listActiveContainments();
      setActiveContainments(Array.isArray(records) ? records : []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    refreshContainments();
    const interval = setInterval(refreshContainments, 5000);
    return () => clearInterval(interval);
  }, [refreshContainments]);

  const executeContainment = useCallback(async (pending) => {
    if (pending.kind === 'isolate-pod') {
      const evt = pending.evt;
      setFeedback({ type: 'warning', message: `⚡ SOAR: Isolating pod '${evt.pod}' in ns '${evt.namespace || namespace}' on cluster '${clusterName}' (${effectiveProvider})...` });
      try {
        const res = await isolatePod({
          podName: evt.pod,
          namespace: evt.namespace || namespace,
          clusterName,
          provider: effectiveProvider,
          reason: `BattleStation eBPF trigger: ${evt.rule || evt.title || 'runtime event'}`
        });
        setFeedback(describeContainment(res, `Pod '${evt.pod}'`));
        refreshContainments();
      } catch (err) {
        setFeedback({ type: 'error', message: `✖ Containment failed: ${err.message}` });
      }
    } else if (pending.kind === 'block-ip') {
      const evt = pending.evt;
      setFeedback({ type: 'warning', message: `⚡ SOAR: Recording IP block request for '${pending.ip}'...` });
      try {
        const res = await blockIp({
          ip: pending.ip,
          clusterName,
          provider: effectiveProvider,
          reason: `BattleStation IDS alert: ${evt.signature || evt.title || 'network event'}`
        });
        setFeedback(describeContainment(res, `IP '${pending.ip}'`));
        refreshContainments();
      } catch (err) {
        setFeedback({ type: 'error', message: `✖ IP block failed: ${err.message}` });
      }
    }
  }, [clusterName, effectiveProvider, namespace, refreshContainments]);

  // Keyboard controls
  useInput(async (input, key) => {
    // Confirmation gate first (ModulesView/InstancesView pattern):
    // only [y] executes an armed containment, any other key cancels.
    if (pendingContainment) {
      const pending = pendingContainment;
      setPendingContainment(null);
      if (input === 'y' || input === 'Y') {
        await executeContainment(pending);
      } else {
        setFeedback({
          type: 'info',
          message: pending.kind === 'isolate-pod'
            ? `Isolation of pod '${pending.evt.pod}' cancelled.`
            : `IP block for '${pending.ip}' cancelled.`
        });
      }
      return;
    }

    // Back navigation
    if (key.escape || input === 'q') {
      if (onNavigate) onNavigate('HUB');
      return;
    }

    // Switch pane
    if (key.tab || input === '\t') {
      setActivePane(p => (p === 'falco' ? 'network' : 'falco'));
      return;
    }

    // Scroll
    if (key.upArrow || input === 'k') {
      if (activePane === 'falco') {
        setFalcoCursor(c => Math.max(0, c - 1));
      } else {
        setNetworkCursor(c => Math.max(0, c - 1));
      }
      return;
    }
    if (key.downArrow || input === 'j') {
      if (activePane === 'falco') {
        setFalcoCursor(c => Math.min(Math.max(0, falcoEvents.length - 1), c + 1));
      } else {
        setNetworkCursor(c => Math.min(Math.max(0, networkEvents.length - 1), c + 1));
      }
      return;
    }

    // Toggle Socket Heatmap Matrix [m]
    if (input === 'm' || input === 'M') {
      setShowHeatmap(h => !h);
      setFeedback({
        type: 'info',
        message: !showHeatmap
          ? '📊 Socket Heatmap (derived from provided network events only)'
          : '📊 Stream Mode Restored'
      });
      return;
    }

    // Pause / Resume [p] / [Space] — only meaningful with a live source.
    if (input === 'p' || input === 'P' || input === ' ') {
      if (!dataSourceConnected) {
        setFeedback({
          type: 'info',
          message: '⏸ No live stream connected — nothing to pause or resume.'
        });
        return;
      }
      setIsPaused(p => !p);
      setFeedback({
        type: 'info',
        message: !isPaused ? '⏸ Stream PAUSED' : '▶ Stream RESUMED'
      });
      return;
    }

    // Active Containment [x]: arms confirmation; [y] executes.
    if (input === 'x' || input === 'X') {
      const evt = activePane === 'falco' ? falcoEvents[falcoCursor] : networkEvents[networkCursor];
      if (!evt) {
        setFeedback({
          type: 'error',
          message: hasSource
            ? '✖ No event selected — nothing to contain.'
            : '✖ No data source connected — no events to contain.'
        });
        return;
      }
      if (evt.synthetic === true) {
        setFeedback({
          type: 'error',
          message: '✖ Containment disabled: selected event is SYNTHETIC demo data, not an observed incident.'
        });
        return;
      }
      if (activePane === 'falco') {
        if (!evt.pod) {
          setFeedback({ type: 'error', message: '✖ Selected event names no pod — cannot isolate.' });
          return;
        }
        if (!clusterName || !effectiveProvider) {
          setFeedback({
            type: 'error',
            message:
              '✖ Cannot isolate pod: clusterName/provider not provided to this view ' +
              '(refusing ambient-context containment).'
          });
          return;
        }
        setPendingContainment({ kind: 'isolate-pod', evt });
      } else {
        const ipOnly = evt.dst ? String(evt.dst).split(':')[0] : null;
        if (!ipOnly) {
          setFeedback({ type: 'error', message: '✖ Selected event names no destination IP — cannot block.' });
          return;
        }
        setPendingContainment({ kind: 'block-ip', evt, ip: ipOnly });
      }
      return;
    }

    // Autonomous Agent SOC Investigation [a]
    if (input === 'a' || input === 'A') {
      const targetObj = activePane === 'falco' ? falcoEvents[falcoCursor] : networkEvents[networkCursor];
      if (!targetObj) {
        setFeedback({
          type: 'error',
          message: hasSource
            ? '✖ No event selected — nothing to investigate.'
            : '✖ No data source connected — no events to investigate.'
        });
        return;
      }
      if (targetObj.synthetic === true) {
        setFeedback({
          type: 'error',
          message: '✖ Investigation disabled: selected event is SYNTHETIC demo data, not an observed incident.'
        });
        return;
      }
      setIsInvestigating(true);
      const targetDesc = activePane === 'falco' ? targetObj.pod : targetObj.dst?.split(':')[0];
      setFeedback({ type: 'info', message: `🤖 Agent SOC: Launching investigation on ${targetDesc} (automated containment OFF)...` });

      try {
        const investigation = await runAgentSocInvestigation({
          incidentId: `IR-${Date.now().toString(36).toUpperCase()}`,
          target: targetDesc || 'unknown-target',
          triggerAlert: {
            title: activePane === 'falco' ? (targetObj.rule || targetObj.title) : (targetObj.signature || targetObj.title),
            source: activePane === 'falco' ? 'Falco eBPF' : 'Suricata IDS',
            details: targetObj.message || targetObj.payload || targetObj.details
          },
          // A single keypress in this view must not authorize the
          // investigator to contain on its own; containment here is
          // the explicit arm-then-[y] [x] flow above.
          automatedContainment: false
        });

        setFeedback({
          type: 'success',
          message: `✔ SOC Investigation Complete: Verdict [${investigation.verdict?.threatLevel || 'unknown'}]`
        });
      } catch (err) {
        setFeedback({ type: 'error', message: `✖ Agent SOC error: ${err.message}` });
      } finally {
        setIsInvestigating(false);
      }
      return;
    }

    // Copy event [c]
    if (input === 'c' || input === 'C') {
      const selected = activePane === 'falco' ? falcoEvents[falcoCursor] : networkEvents[networkCursor];
      if (selected) {
        copyToClipboard(JSON.stringify(selected, null, 2));
        setFeedback({ type: 'success', message: '✔ Copied event details to clipboard' });
      } else {
        setFeedback({ type: 'error', message: '✖ No event selected — nothing to copy.' });
      }
      return;
    }
  });

  const getSevColor = (sev) => {
    switch (sev) {
      case 'CRITICAL': return 'red';
      case 'HIGH':
      case 'WARNING': return 'yellow';
      case 'MEDIUM':
      case 'NOTICE': return 'cyan';
      default: return 'gray';
    }
  };

  const streamTag = !hasSource
    ? ' NO SOURCE '
    : isSynthetic
      ? ' SYNTHETIC '
      : isPaused
        ? ' PAUSED '
        : dataSourceConnected
          ? ' LIVE STREAM '
          : ' PROVIDED EVENTS ';

  // Containment counts by real record status — listActiveContainments
  // returns every non-RELEASED record, so labelling the total "Active"
  // would claim STAGED records are in effect (D-3 class).
  const containmentCounts = activeContainments.reduce((acc, rec) => {
    const status = rec?.status || 'UNKNOWN';
    acc[status] = (acc[status] || 0) + 1;
    return acc;
  }, {});
  const containmentSummary = activeContainments.length === 0
    ? '0 records'
    : Object.entries(containmentCounts).map(([status, n]) => `${n} ${status}`).join(', ');

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%' },

    // Header
    React.createElement(
      Box,
      {
        justifyContent: 'space-between',
        borderStyle: 'double',
        borderColor: theme.border || 'cyan',
        paddingX: 1,
        marginBottom: 1
      },
      React.createElement(
        Box,
        null,
        React.createElement(Text, { bold: true, color: 'cyan' }, '⚔️  VIGILANTE BATTLE STATION '),
        React.createElement(Text, { color: 'gray' }, '| eBPF Runtime Events + IDS/IPS Network Stream'),
        React.createElement(
          Text,
          { color: 'gray' },
          ` | Cluster: ${clusterName || 'unknown'}${effectiveProvider ? ` (${effectiveProvider})` : ''} | ${domain}`
        )
      ),
      React.createElement(
        Box,
        null,
        React.createElement(PulseIndicator, { active: isLive }),
        React.createElement(
          Text,
          { color: isLive ? 'green' : 'yellow', bold: true },
          streamTag
        ),
        React.createElement(Text, { color: 'gray' }, ' | Containments: '),
        React.createElement(
          Text,
          { color: (containmentCounts.ACTIVE || 0) > 0 ? 'red' : 'green', bold: true },
          containmentSummary
        )
      )
    ),

    !hasSource
      ? React.createElement(
          Box,
          { borderStyle: 'double', borderColor: 'yellow', flexDirection: 'column', padding: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'yellow', bold: true },
            '⚠ NO DATA SOURCE CONNECTED'
          ),
          React.createElement(
            Text,
            { color: 'white' },
            'No Falco or Suricata/Zeek telemetry has been provided to this view, so ' +
              'runtime and network threat state is UNKNOWN — this is not an all-clear ' +
              'and not a live stream.'
          ),
          React.createElement(
            Text,
            { color: 'gray' },
            'Pass initialFalcoEvents / initialNetworkEvents from a real telemetry ' +
              'source (and dataSourceConnected for a live feed) to populate this view.'
          )
        )
      : null,

    isSynthetic
      ? React.createElement(
          Box,
          { borderStyle: 'single', borderColor: 'yellow', paddingX: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'yellow', bold: true },
            '⚠ SYNTHETIC EVENTS: demo data, not observed telemetry. ' +
              'Containment [x] and investigation [a] are disabled on synthetic events.'
          )
        )
      : null,

    // Sub-header instructions & hotkeys
    React.createElement(
      Box,
      { flexDirection: 'row', justifyContent: 'space-between', paddingX: 1, marginBottom: 1 },
      React.createElement(
        Box,
        null,
        React.createElement(Text, { color: 'yellow', bold: true }, '[Tab] '),
        React.createElement(Text, { color: 'white' }, 'Switch Stream  '),
        React.createElement(Text, { color: 'magenta', bold: true }, '[m] '),
        React.createElement(Text, { color: 'white' }, 'Socket Heatmap  '),
        React.createElement(Text, { color: 'red', bold: true }, '[x] '),
        React.createElement(Text, { color: 'white' }, 'SOAR Isolate/Block (then [y] to confirm)  '),
        React.createElement(Text, { color: 'cyan', bold: true }, '[a] '),
        React.createElement(Text, { color: 'white' }, 'Agent SOC ReAct  '),
        React.createElement(Text, { color: 'green', bold: true }, '[Space/p] '),
        React.createElement(Text, { color: 'white' }, 'Pause/Resume  '),
        React.createElement(Text, { color: 'blue', bold: true }, '[c] '),
        React.createElement(Text, { color: 'white' }, 'Copy Event  '),
        React.createElement(Text, { color: 'gray', bold: true }, '[q/Esc] '),
        React.createElement(Text, { color: 'white' }, 'Hub')
      ),
      isInvestigating
        ? React.createElement(Text, { color: 'magenta', bold: true }, '🤖 ReAct SOC Investigator running in background...')
        : null
    ),

    // Armed containment confirmation banner
    pendingContainment
      ? React.createElement(
          Box,
          { paddingX: 1, marginBottom: 1, borderStyle: 'single', borderColor: 'red' },
          React.createElement(
            Text,
            { color: 'red', bold: true },
            pendingContainment.kind === 'isolate-pod'
              ? `⚠ Isolate pod '${pendingContainment.evt.pod}' in namespace '${pendingContainment.evt.namespace || namespace}' ` +
                `on cluster '${clusterName}' (${effectiveProvider}) via NetworkPolicy? Press [y] to confirm, any other key to cancel.`
              : `⚠ Block IP '${pendingContainment.ip}'? Note: the SOAR engine records IP blocks as STAGED ` +
                '(rendered, never executed) — confirming records the request, it does not block the IP. ' +
                'Press [y] to confirm, any other key to cancel.'
          )
        )
      : null,

    // Feedback Toast / Alert
    feedback
      ? React.createElement(
          Box,
          {
            paddingX: 1,
            marginBottom: 1,
            borderStyle: 'single',
            borderColor: feedback.type === 'error' ? 'red' : feedback.type === 'warning' ? 'yellow' : feedback.type === 'info' ? 'cyan' : 'green'
          },
          React.createElement(
            Text,
            {
              color: feedback.type === 'error' ? 'red' : feedback.type === 'warning' ? 'yellow' : feedback.type === 'info' ? 'cyan' : 'green',
              bold: true
            },
            feedback.message
          )
        )
      : null,

    // Main Content: Socket Heatmap OR Split-Pane Streams
    showHeatmap
      ? React.createElement(
          Box,
          {
            flexDirection: 'column',
            width: '100%',
            borderStyle: 'round',
            borderColor: 'magenta',
            padding: 1
          },
          React.createElement(
            Box,
            { justifyContent: 'space-between', marginBottom: 1 },
            React.createElement(Text, { bold: true, color: 'magenta' }, '🌐 Socket Density Heatmap (Half-Block ANSI ▀)'),
            React.createElement(
              Text,
              { color: 'gray' },
              `Derived from ${networkEvents.length} provided network event(s) only`
            )
          ),
          networkEvents.length === 0
            ? React.createElement(
                Text,
                { color: 'yellow' },
                'No network events provided — socket density is UNKNOWN, not zero traffic.'
              )
            : React.createElement(Text, null, renderHalfBlockHeatmap(generateSocketGrid(networkEvents), { colorScale: 'greenToRed' })),
          React.createElement(
            Box,
            { marginTop: 1 },
            React.createElement(Text, { color: 'gray' }, 'Press [m] to switch back to the dual streams.')
          )
        )
      : React.createElement(
          Box,
          { flexDirection: 'row', width: '100%' },

      // Left Pane: Falco eBPF Events
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'round',
          borderColor: activePane === 'falco' ? 'cyan' : 'gray',
          padding: 1,
          marginRight: 1
        },
        React.createElement(
          Box,
          { justifyContent: 'space-between', marginBottom: 1 },
          React.createElement(
            Text,
            { bold: true, color: activePane === 'falco' ? 'cyan' : 'white', underline: true },
            `🛡️ Falco eBPF Runtime Events (${falcoEvents.length})`
          ),
          React.createElement(Text, { color: 'gray' }, activePane === 'falco' ? '● FOCUSED' : '')
        ),
        falcoEvents.length === 0
          ? React.createElement(
              Text,
              { color: 'gray' },
              hasFalcoSource || dataSourceConnected
                ? 'No Falco events from the connected source.'
                : 'No Falco source connected — runtime events UNKNOWN.'
            )
          : null,
        falcoEvents.slice(0, 10).map((evt, idx) => {
          const isSelected = activePane === 'falco' && idx === falcoCursor;
          return React.createElement(
            Box,
            { key: evt.id || `falco-${idx}`, flexDirection: 'column', marginBottom: 1 },
            React.createElement(
              Box,
              { flexDirection: 'row', justifyContent: 'space-between' },
              React.createElement(
                Text,
                { color: isSelected ? 'cyan' : 'white', bold: isSelected },
                `${isSelected ? '▶ ' : '  '}[${evt.time || evt.timestamp || 'unknown-time'}]${evt.synthetic === true ? ' [SYNTHETIC]' : ''} `
              ),
              React.createElement(
                Text,
                { color: getSevColor(evt.severity), bold: true },
                `[${evt.severity || 'UNKNOWN'}]`
              )
            ),
            React.createElement(
              Text,
              { color: 'yellow', bold: true, marginLeft: 2 },
              `Rule: ${evt.rule || evt.title || 'unknown rule'}`
            ),
            React.createElement(
              Text,
              { color: 'gray', marginLeft: 2 },
              `Pod: ${evt.pod || 'unknown'} (ns: ${evt.namespace || 'unknown'}) | Proc: ${evt.proc || 'unknown'}`
            ),
            React.createElement(
              Text,
              { color: 'white', dimColor: true, marginLeft: 2 },
              evt.message || evt.details || ''
            )
          );
        })
      ),

      // Right Pane: Zeek & Suricata Network Stream
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'round',
          borderColor: activePane === 'network' ? 'cyan' : 'gray',
          padding: 1
        },
        React.createElement(
          Box,
          { justifyContent: 'space-between', marginBottom: 1 },
          React.createElement(
            Text,
            { bold: true, color: activePane === 'network' ? 'cyan' : 'white', underline: true },
            `🚨 Zeek & Suricata IDS/IPS Network Stream (${networkEvents.length})`
          ),
          React.createElement(Text, { color: 'gray' }, activePane === 'network' ? '● FOCUSED' : '')
        ),
        networkEvents.length === 0
          ? React.createElement(
              Text,
              { color: 'gray' },
              hasNetworkSource || dataSourceConnected
                ? 'No network events from the connected source.'
                : 'No network source connected — IDS events UNKNOWN.'
            )
          : null,
        networkEvents.slice(0, 10).map((evt, idx) => {
          const isSelected = activePane === 'network' && idx === networkCursor;
          return React.createElement(
            Box,
            { key: evt.id || `network-${idx}`, flexDirection: 'column', marginBottom: 1 },
            React.createElement(
              Box,
              { flexDirection: 'row', justifyContent: 'space-between' },
              React.createElement(
                Text,
                { color: isSelected ? 'cyan' : 'white', bold: isSelected },
                `${isSelected ? '▶ ' : '  '}[${evt.time || evt.timestamp || 'unknown-time'}] [${evt.proto || 'unknown'}]${evt.synthetic === true ? ' [SYNTHETIC]' : ''}`
              ),
              React.createElement(
                Text,
                { color: getSevColor(evt.severity), bold: true },
                `[${evt.severity || 'UNKNOWN'}]`
              )
            ),
            React.createElement(
              Text,
              { color: 'magenta', bold: true, marginLeft: 2 },
              evt.signature || evt.title || 'unknown signature'
            ),
            React.createElement(
              Text,
              { color: 'cyan', marginLeft: 2 },
              `${evt.src || 'unknown'} ➔ ${evt.dst || 'unknown'}`
            ),
            React.createElement(
              Text,
              { color: 'white', dimColor: true, marginLeft: 2 },
              evt.payload || evt.message || evt.details || ''
            )
          );
        })
      )
    )
  );
});
