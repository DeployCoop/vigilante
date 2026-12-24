/**
 * VIGILANTE Interactive MITRE ATT&CK Matrix & Coverage Gap Explorer View
 * React Ink terminal dashboard visualizing enterprise tactics, covered vs gap techniques,
 * and security posture scores using ANSI terminal canvas grids.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { useTheme } from './theme.js';
import { renderMitreHeatmapGrid } from './canvas.js';
import { generateMitreCoverageMatrix, MITRE_TACTICS } from '../engine/mitre.js';

/**
 * D-6: `generateMitreCoverageMatrix` returns
 * `{ coveragePercent, matrix, tacticBreakdown, totalTechniques,
 *    coveredTechniques, gapTechniques, activeModules, generatedAt }`
 * where `matrix` is an array of
 * `{ id, name, tactic, simulated, playbook, sensors, status }`
 * (status FULL | PARTIAL | GAP). This view previously read
 * `coverageData.coverageMap` / `coverageData.overallCoveragePercent`
 * (fields the engine never returns), so the header always showed
 * `undefined || 100` = 100% while the grid rendered all-GAP.
 * The engine shape is now mapped explicitly; unknown coverage is
 * shown as unknown, never defaulted to 100.
 */
function coverageMapFromMatrix(matrix) {
  const coverageMap = {};
  if (!Array.isArray(matrix)) return coverageMap;
  for (const item of matrix) {
    if (!item || !item.id) continue;
    coverageMap[item.id] = {
      tacticName: item.tactic,
      // FULL = simulated + sensor-mapped, PARTIAL = one of the two.
      coverage: item.status === 'FULL' ? 100 : item.status === 'PARTIAL' ? 50 : 0,
      status: item.status
    };
  }
  return coverageMap;
}

export function MitreView({ onReturn = null, initialCoverageData = null }) {
  const theme = useTheme();
  const { exit } = useApp();
  const [coverageData, setCoverageData] = useState(initialCoverageData);
  const [loading, setLoading] = useState(!initialCoverageData);
  const [loadError, setLoadError] = useState(null);

  const loadMatrix = useCallback(() => {
    try {
      setLoading(true);
      setLoadError(null);
      setCoverageData(generateMitreCoverageMatrix());
    } catch (err) {
      // Fail closed: no matrix means coverage is UNKNOWN. Keep any
      // previously loaded matrix rather than fabricating a fallback.
      setLoadError(err?.message || 'coverage matrix generation failed');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!initialCoverageData) {
      loadMatrix();
    }
  }, [initialCoverageData, loadMatrix]);

  useInput((input, key) => {
    if (key.escape || input === 'q') {
      if (typeof onReturn === 'function') {
        onReturn();
      } else {
        exit();
      }
    } else if (input === 'r') {
      loadMatrix();
    }
  });

  const coveragePercent = coverageData?.coveragePercent;
  const coverageLabel = loading && !coverageData
    ? 'Loading...'
    : typeof coveragePercent === 'number'
      ? `Overall Coverage: ${coveragePercent}%` +
        (typeof coverageData.coveredTechniques === 'number' && typeof coverageData.totalTechniques === 'number'
          ? ` (${coverageData.coveredTechniques}/${coverageData.totalTechniques} techniques, ${coverageData.gapTechniques ?? 'unknown'} gaps)`
          : '')
      : 'Overall Coverage: unknown';

  // Only tactics the engine actually assessed (tacticBreakdown total
  // > 0) go in the grid; a tactic with no core techniques is
  // unassessed, and rendering it as GAP 0% would invent a finding.
  const assessedTactics = coverageData?.tacticBreakdown
    ? MITRE_TACTICS.filter((t) => (coverageData.tacticBreakdown[t.name]?.total ?? 0) > 0)
    : MITRE_TACTICS;
  const renderedGrid = coverageData
    ? renderMitreHeatmapGrid(coverageMapFromMatrix(coverageData.matrix), assessedTactics)
    : null;

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%' },

    // Header banner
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
        Text,
        { bold: true, color: 'cyan' },
        '🥋 MITRE ATT&CK® COVERAGE MATRIX & DEFENSIVE GAPS'
      ),
      React.createElement(
        Text,
        { color: 'yellow', bold: true },
        coverageLabel
      )
    ),

    // Sub-header instructions. Coverage basis stated honestly: the
    // engine counts a technique as covered when a simulation playbook
    // and/or a registered sensor maps to it — that is mapped coverage,
    // not observed detection efficacy.
    React.createElement(
      Box,
      { flexDirection: 'column', paddingX: 1, marginBottom: 1 },
      React.createElement(
        Box,
        { flexDirection: 'row', justifyContent: 'space-between' },
        React.createElement(
          Box,
          null,
          React.createElement(Text, { color: 'green', bold: true }, '[r] '),
          React.createElement(Text, { color: 'white' }, 'Recalculate Matrix  '),
          React.createElement(Text, { color: 'gray', bold: true }, '[q/Esc] '),
          React.createElement(Text, { color: 'white' }, 'Return to Hub')
        ),
        React.createElement(
          Text,
          { color: 'gray' },
          'Tactics: TA0043 (Reconnaissance) -> TA0040 (Impact)'
        )
      ),
      React.createElement(
        Text,
        { color: 'gray' },
        'Basis: technique mapped to a simulation playbook and/or registered sensor ' +
          '(FULL = both, PARTIAL = one). Mapped coverage, not measured detection.'
      )
    ),

    loadError
      ? React.createElement(
          Box,
          { borderStyle: 'single', borderColor: 'red', paddingX: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: 'red', bold: true },
            `✖ Coverage matrix unavailable: ${loadError} — coverage is UNKNOWN.`
          )
        )
      : null,

    // Rendered ANSI Canvas Grid (or honest unknown state)
    React.createElement(
      Box,
      {
        flexDirection: 'column',
        borderStyle: 'round',
        borderColor: theme.border || 'gray',
        padding: 1,
        marginBottom: 1
      },
      renderedGrid
        ? React.createElement(Text, null, renderedGrid)
        : React.createElement(
            Text,
            { color: 'yellow', bold: true },
            loading ? 'Loading coverage matrix...' : '⚠ No coverage data — tactic coverage is UNKNOWN.'
          )
    )
  );
}
