/**
 * VIGILANTE Interactive Terminal Attack Timeline & Causal DAG Explorer
 * React Ink terminal view enabling operators to traverse attack sequences,
 * trace causal parent-child processes, isolate root cause, and evaluate dwell time.
 */

import React, { useState, useMemo } from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { useTheme } from './theme.js';
import {
  buildCausalTimeline,
  identifyRootCause,
  calculateDwellTime
} from '../engine/timeline.js';

/**
 * D-4: this view previously fell back to a hardcoded five-event
 * incident (webshell -> token exfil -> secrets vault) whenever the
 * caller passed no `initialEvents` — which is how App wires it — and
 * presented that invented incident, its root cause and its dwell time
 * as forensic fact. The default events are deleted. With no events
 * supplied the view shows an honest no-data-source state; root cause
 * and dwell time are UNKNOWN, not derived from fabricated events.
 * Caller-supplied events flagged `synthetic: true` are bannered as
 * synthetic (the timeline engine drops the flag when building nodes,
 * so it is read from the raw input here).
 */
export function TimelineView({ onReturn = null, initialEvents = null }) {
  const theme = useTheme();
  const { exit } = useApp();

  const hasEvents = Array.isArray(initialEvents) && initialEvents.length > 0;
  const isSynthetic = hasEvents && initialEvents.some((evt) => evt && evt.synthetic === true);

  const dag = useMemo(() => {
    return buildCausalTimeline(hasEvents ? initialEvents : []);
  }, [hasEvents, initialEvents]);

  const [selectedIndex, setSelectedIndex] = useState(0);
  const [showBranchesOnly, setShowBranchesOnly] = useState(false);

  // "Branches only" = events participating in a causal edge (as source
  // or target); isolated events are hidden in that mode.
  const displayNodes = useMemo(() => {
    if (!showBranchesOnly) return dag.nodes;
    const inBranch = new Set();
    for (const edge of dag.edges) {
      inBranch.add(edge.from);
      inBranch.add(edge.to);
    }
    return dag.nodes.filter((node) => inBranch.has(node.id));
  }, [dag, showBranchesOnly]);

  const selectedNode = displayNodes[selectedIndex] || displayNodes[0] || null;
  const rootCause = useMemo(() => identifyRootCause(dag), [dag]);
  const dwellTime = useMemo(() => calculateDwellTime(dag), [dag]);

  useInput((input, key) => {
    if (key.escape || input === 'q') {
      if (typeof onReturn === 'function') {
        onReturn();
      } else {
        exit();
      }
      return;
    }

    if (key.upArrow || input === 'k') {
      setSelectedIndex(idx => Math.max(0, idx - 1));
    }
    if (key.downArrow || input === 'j') {
      setSelectedIndex(idx => Math.min(Math.max(0, displayNodes.length - 1), idx + 1));
    }

    // Toggle branches
    if (input === 'b' || input === 'B') {
      setShowBranchesOnly(v => !v);
      setSelectedIndex(0);
    }
  });

  const getSeverityColor = (sev) => {
    switch (sev) {
      case 'CRITICAL': return 'red';
      case 'HIGH': return 'yellow';
      case 'MEDIUM': return 'cyan';
      default: return 'gray';
    }
  };

  const outgoingEdges = selectedNode ? (dag.adjacency.get(selectedNode.id) || []) : [];

  const header = React.createElement(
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
      React.createElement(Text, { bold: true, color: 'cyan' }, '⚡ VIGILANTE ATTACK TIMELINE & CAUSAL DAG '),
      React.createElement(Text, { color: 'gray' }, '| Multi-Stage Forensic Causality Analysis')
    ),
    hasEvents
      ? React.createElement(
          Box,
          null,
          React.createElement(Text, { color: 'yellow', bold: true }, `Events: ${dag.nodes.length} `),
          React.createElement(Text, { color: 'gray' }, `| Causal Links: ${dag.edges.length} | `),
          React.createElement(Text, { color: 'magenta', bold: true }, `Dwell Time: ${dwellTime.dwellTimeString ?? 'unknown'}`)
        )
      : React.createElement(
          Text,
          { color: 'yellow', bold: true },
          'Events: unknown | Dwell Time: unknown'
        )
  );

  const hotkeys = React.createElement(
    Box,
    { flexDirection: 'row', paddingX: 1, marginBottom: 1 },
    React.createElement(Text, { color: 'yellow', bold: true }, '[↑/↓ or j/k] '),
    React.createElement(Text, { color: 'white' }, 'Select Event  '),
    React.createElement(Text, { color: 'cyan', bold: true }, '[b] '),
    React.createElement(Text, { color: 'white' }, `Toggle Branches (${showBranchesOnly ? 'ONLY' : 'ALL'})  `),
    React.createElement(Text, { color: 'gray' }, '[q/Esc] Return to Hub')
  );

  if (!hasEvents) {
    return React.createElement(
      Box,
      { flexDirection: 'column', width: '100%' },
      header,
      hotkeys,
      React.createElement(
        Box,
        { borderStyle: 'double', borderColor: 'yellow', flexDirection: 'column', padding: 1 },
        React.createElement(
          Text,
          { color: 'yellow', bold: true },
          '⚠ NO DATA SOURCE CONNECTED'
        ),
        React.createElement(
          Text,
          { color: 'white' },
          'No incident events have been provided to this view, so there is no ' +
            'timeline to analyse: root cause, causality and dwell time are UNKNOWN.'
        ),
        React.createElement(
          Text,
          { color: 'gray' },
          'Pass `initialEvents` from a real incident/telemetry source to build the causal DAG here.'
        )
      )
    );
  }

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%' },
    header,
    hotkeys,

    isSynthetic
      ? React.createElement(
          Box,
          { borderStyle: 'single', borderColor: 'yellow', paddingX: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'yellow', bold: true },
            '⚠ SYNTHETIC EVENTS: this timeline was built from synthetic/demo input, ' +
              'not observed incident telemetry. Root cause and dwell time describe the demo data only.'
          )
        )
      : null,

    // Split Content Pane
    React.createElement(
      Box,
      { flexDirection: 'row', width: '100%' },

      // Left Column: Chronological Event List
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'single',
          borderColor: 'gray',
          paddingX: 1
        },
        React.createElement(
          Text,
          { bold: true, color: 'cyan', marginBottom: 1 },
          `CHRONOLOGICAL INCIDENT EVENTS (${displayNodes.length}${showBranchesOnly ? ` of ${dag.nodes.length}, branches only` : ''})`
        ),
        displayNodes.length === 0
          ? React.createElement(
              Text,
              { color: 'gray' },
              'No events participate in a causal branch. Press [b] to show all events.'
            )
          : null,
        displayNodes.map((node, idx) => {
          const isSelected = selectedNode && node.id === selectedNode.id;
          const isRoot = node.id === rootCause.rootCauseNode?.id;
          const sevColor = getSeverityColor(node.severity);

          return React.createElement(
            Box,
            { key: node.id, flexDirection: 'row', justifyContent: 'space-between' },
            React.createElement(
              Text,
              { color: isSelected ? 'cyan' : 'white', bold: isSelected },
              `${isSelected ? '▶ ' : '  '}${isRoot ? '★ ' : ''}[#${node.index}] ${node.title.substring(0, 32)}`
            ),
            React.createElement(
              Text,
              { color: sevColor },
              `[${node.severity}]`
            )
          );
        })
      ),

      // Right Column: Causality & Root Cause Inspector
      React.createElement(
        Box,
        {
          flexDirection: 'column',
          width: '50%',
          borderStyle: 'single',
          borderColor: 'cyan',
          paddingX: 1,
          marginLeft: 1
        },
        React.createElement(
          Text,
          { bold: true, color: 'magenta', marginBottom: 1 },
          'CAUSAL ROOT-CAUSE INSPECTOR'
        ),
        React.createElement(
          Text,
          { color: 'yellow', bold: true },
          `Root Cause Entry: ${rootCause.rootCauseNode?.title || 'Unknown'}`
        ),
        React.createElement(
          Text,
          { color: 'gray' },
          `Attribution Confidence: ${(rootCause.confidence * 100).toFixed(0)}% | Cascade Reach: ${rootCause.cascadeLength} events`
        ),
        React.createElement(Box, { height: 1 }),
        selectedNode && React.createElement(
          Box,
          { flexDirection: 'column' },
          React.createElement(Text, { color: 'cyan', bold: true }, `Selected: [#${selectedNode.index}] ${selectedNode.title}`),
          React.createElement(Text, { color: 'white' }, `Target Entity:    ${selectedNode.entity}`),
          React.createElement(Text, { color: 'white' }, `MITRE Technique:  ${selectedNode.mitreTechnique || 'None'}`),
          selectedNode.command && React.createElement(Text, { color: 'yellow' }, `Command Line:     ${selectedNode.command}`),
          React.createElement(Text, { color: 'gray' }, `Details:          ${selectedNode.details}`),
          React.createElement(Box, { height: 1 }),
          React.createElement(Text, { color: 'green', bold: true }, `Downstream Causality (${outgoingEdges.length}):`),
          outgoingEdges.length === 0
            ? React.createElement(Text, { color: 'gray' }, '  └─ Terminal event in attack branch (no further causality)')
            : outgoingEdges.map((edge, i) => (
                React.createElement(
                  Text,
                  { key: i, color: 'white' },
                  `  ├─► [${edge.type}] ➔ ${edge.description}`
                )
              ))
        )
      )
    )
  );
}
