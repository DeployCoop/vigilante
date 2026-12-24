import React from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { auditWorkloadIdentity, auditCloudStorageExposure, calculateCloudRiskScore } from '../engine/cloudsec.js';
import { useTheme } from './theme.js';

/**
 * Multi-cloud identity / CSPM posture view.
 *
 * D-4: this view previously audited hardcoded mock workloads/buckets
 * (a public `prod-db-dumps` bucket, an AdministratorAccess IRSA role)
 * and presented the resulting composite risk score as real posture.
 * The mock data is deleted. The view now renders only caller-supplied
 * `workloads` / `buckets`; with neither supplied it shows an honest
 * no-data-source state and no risk score (unknown, not 0/CLEAN).
 */
export function CloudSecView({ onBack = null, workloads = null, buckets = null }) {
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

  const hasWorkloads = Array.isArray(workloads);
  const hasBuckets = Array.isArray(buckets);
  const hasSource = hasWorkloads || hasBuckets;
  const partialSource = hasSource && !(hasWorkloads && hasBuckets);

  const idFindings = hasWorkloads ? auditWorkloadIdentity(workloads) : [];
  const storageFindings = hasBuckets ? auditCloudStorageExposure(buckets) : [];
  // Only score what was actually audited; a missing input is UNKNOWN,
  // never silently treated as a clean audit of that surface.
  const risk = hasSource ? calculateCloudRiskScore([...idFindings, ...storageFindings]) : null;

  const header = React.createElement(
    Box,
    { borderStyle: 'round', borderColor: theme.primary || 'cyan', paddingX: 1, marginBottom: 1 },
    React.createElement(
      Text,
      { color: theme.header || 'cyan', bold: true },
      '☁️ Multi-Cloud Workload Identity & CSPM Security Posture'
    )
  );
  const subHeader = React.createElement(
    Box,
    { marginBottom: 1 },
    React.createElement(
      Text,
      { color: theme.muted || 'gray' },
      'AWS IRSA, GCP Workload Identity, Azure Client IDs, and Storage Exposure'
    )
  );
  // Only keys this view actually handles are advertised (D-4: the old
  // [r] Rescan / [p] Export footer keys had no useInput behind them).
  const footer = React.createElement(
    Box,
    { marginTop: 1, borderStyle: 'single', borderColor: theme.border || 'gray', paddingX: 1 },
    React.createElement(Text, { color: theme.muted || 'gray' }, '[Esc/q] Back to Hub')
  );

  if (!hasSource) {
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
          'No cloud workload or storage inventory has been provided to this view, ' +
            'so cloud posture is UNKNOWN. No risk score is shown: an unaudited ' +
            'surface is not a clean one.'
        ),
        React.createElement(
          Text,
          { color: theme.muted || 'gray' },
          'Pass `workloads` and/or `buckets` from a real cloud inventory to audit them here.'
        )
      ),
      footer
    );
  }

  return React.createElement(
    Box,
    { flexDirection: 'column', width: '100%', height: '100%', padding: 1 },
    header,
    subHeader,
    partialSource
      ? React.createElement(
          Box,
          { borderStyle: 'single', borderColor: theme.warning || 'yellow', paddingX: 1, marginBottom: 1 },
          React.createElement(
            Text,
            { color: theme.warning || 'yellow', bold: true },
            `⚠ PARTIAL DATA SOURCE: ${hasWorkloads ? 'storage buckets' : 'workloads'} not provided — ` +
              'that surface is UNKNOWN and is not included in the score below.'
          )
        )
      : null,
    React.createElement(
      Box,
      {
        borderStyle: 'double',
        borderColor: risk.tier === 'CRITICAL' ? (theme.error || 'red') : (theme.warning || 'yellow'),
        flexDirection: 'column',
        padding: 1,
        marginBottom: 1
      },
      React.createElement(
        Box,
        { justifyContent: 'space-between' },
        React.createElement(
          Text,
          { color: theme.header || 'cyan', bold: true },
          `Composite Cloud Risk${partialSource ? ' (partial source)' : ''}: ${risk.score}/100 [${risk.tier}]`
        ),
        React.createElement(
          Text,
          { color: theme.error || 'red', bold: true },
          `Critical: ${risk.criticalCount} | High: ${risk.highCount}`
        )
      ),
      React.createElement(
        Text,
        { color: theme.muted || 'gray' },
        `Audited: ${hasWorkloads ? `${workloads.length} workload(s)` : 'workloads UNKNOWN'} | ` +
          `${hasBuckets ? `${buckets.length} bucket(s)` : 'buckets UNKNOWN'}`
      )
    ),
    React.createElement(
      Box,
      { borderStyle: 'single', borderColor: theme.border || 'gray', flexDirection: 'column', padding: 1 },
      React.createElement(
        Text,
        { color: theme.accent || 'yellow', bold: true },
        'High-Risk Cloud Workloads & Buckets:'
      ),
      idFindings.length === 0 && storageFindings.length === 0
        ? React.createElement(
            Text,
            { color: theme.muted || 'gray' },
            'No findings in the provided inventory.'
          )
        : null,
      idFindings.map((f, i) =>
        React.createElement(
          Box,
          { key: `id-${i}`, justifyContent: 'space-between' },
          React.createElement(
            Text,
            { color: f.severity === 'CRITICAL' ? (theme.error || 'red') : (theme.text || 'white') },
            `🔑 [${f.provider}] ${f.resourceName}: ${f.message}`
          ),
          React.createElement(Text, { color: theme.warning || 'yellow', bold: true }, `[${f.severity}]`)
        )
      ),
      storageFindings.map((f, i) =>
        React.createElement(
          Box,
          { key: `st-${i}`, justifyContent: 'space-between' },
          React.createElement(
            Text,
            { color: f.severity === 'CRITICAL' ? (theme.error || 'red') : (theme.text || 'white') },
            `🪣 [${f.provider}] ${f.resourceName}: ${f.message}`
          ),
          React.createElement(Text, { color: theme.error || 'red', bold: true }, `[${f.severity}]`)
        )
      )
    ),
    footer
  );
}
