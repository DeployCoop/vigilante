import React from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { buildProcessLineageTree, renderAsciiProcessTree, detectAnomalousProcessLineage } from '../engine/lineage.js';
import { useTheme } from './theme.js';

/**
 * Kernel eBPF process lineage view.
 *
 * D-4: this view previously rendered a hardcoded mock process tree
 * (shell + metadata-IP curl under ingress-nginx) as "Active Anomalies".
 * The mock events are deleted. The view now renders only
 * caller-supplied `events`; with none supplied it shows an honest
 * no-data-source state — zero anomalies from no telemetry would be a
 * false all-clear, so anomaly state is reported as UNKNOWN.
 */
export function LineageView({ onBack = null, events = null }) {
  const theme = useTheme();
  const { exit } = useApp();

  useInput((input, key) => {
    if (key.escape || input === 'q') {
      if (typeof onBack === 'function') {
        onBack();
      } else {
        exit();
      }
    }
  });

  const header = React.createElement(
    Box,
    { borderStyle: 'round', borderColor: theme.primary || 'cyan', paddingX: 1, marginBottom: 1 },
    React.createElement(
      Text,
      { color: theme.header || 'cyan', bold: true },
      '🐝 Kernel-Native eBPF Lineage & Process Ancestry Engine'
    )
  );
  const subHeader = React.createElement(
    Box,
    { marginBottom: 1 },
    React.createElement(
      Text,
      { color: theme.muted || 'gray' },
      'Hierarchical Process Ancestry, Shell Spawns, and Breakout Detection'
    )
  );
  // Only keys this view actually handles are advertised (D-4: the old
  // [r] Refresh / [x] Isolate footer keys had no useInput behind them;
  // isolation of a workload from lineage data is not implemented here
  // and must not be advertised until it is, with a confirm gate).
  const footer = React.createElement(
    Box,
    { marginTop: 1, borderStyle: 'single', borderColor: theme.border || 'gray', paddingX: 1 },
    React.createElement(Text, { color: theme.muted || 'gray' }, '[Esc/q] Back to Hub')
  );

  if (!Array.isArray(events)) {
    return React.createElement(
      Box,
      { flexDirection: 'column', width: '100%', height: '100%', padding: 1 },
      header,
      subHeader,
      React.createElement(
        Box,
        { borderStyle: 'double', borderColor: theme.warning || 'yellow', flexDirection: 'column', padding: 1, marginBottom: 1 },
        React.createElement(
          Text,
          { color: theme.warning || 'yellow', bold: true },
          '⚠ NO DATA SOURCE CONNECTED'
        ),
        React.createElement(
          Text,
          { color: theme.text || 'white' },
          'No eBPF process telemetry has been provided to this view, so process ' +
            'ancestry and anomalies are UNKNOWN — not zero, and not an all-clear.'
        ),
        React.createElement(
          Text,
          { color: theme.muted || 'gray' },
          'Pass `events` from a real eBPF/trace source to inspect lineage here.'
        )
      ),
      footer
    );
  }

  const tree = buildProcessLineageTree(events);
  const anomalies = detectAnomalousProcessLineage(tree);
  const asciiTree = tree.roots.length > 0
    ? tree.roots.map((root) => renderAsciiProcessTree(root)).join('\n')
    : 'No processes in the provided telemetry.';

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%', height: '100%', padding: 1 },
    header,
    subHeader,
    React.createElement(
      Box,
      { marginBottom: 1 },
      React.createElement(
        Text,
        { color: theme.muted || 'gray' },
        `Source: ${events.length} provided process event(s), ${tree.totalProcesses} process(es).`
      )
    ),
    React.createElement(
      Box,
      {
        borderStyle: 'single',
        borderColor: anomalies.length > 0 ? (theme.error || 'red') : (theme.success || 'green'),
        flexDirection: 'column',
        padding: 1,
        marginBottom: 1
      },
      React.createElement(
        Text,
        { color: anomalies.length > 0 ? (theme.error || 'red') : (theme.success || 'green'), bold: true },
        `Active Anomalies (${anomalies.length}):`
      ),
      anomalies.length === 0
        ? React.createElement(
            Text,
            { color: theme.muted || 'gray' },
            'None detected in the provided telemetry.'
          )
        : null,
      anomalies.map((a, i) =>
        React.createElement(
          Box,
          { key: i, marginY: 0 },
          React.createElement(Text, { color: theme.error || 'red' }, `🚨 [${a.mitreTechnique}] ${a.message}`)
        )
      )
    ),
    React.createElement(
      Box,
      { borderStyle: 'single', borderColor: theme.border || 'gray', flexDirection: 'column', padding: 1 },
      React.createElement(Text, { color: theme.accent || 'yellow', bold: true }, 'Process Hierarchy Tree:'),
      React.createElement(Text, { color: theme.text || 'white' }, asciiTree)
    ),
    footer
  );
}
