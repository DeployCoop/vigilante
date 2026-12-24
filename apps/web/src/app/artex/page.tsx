'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, RefreshCw, Play, CheckCircle2, XCircle, ExternalLink } from 'lucide-react';

interface ArtexStatusResponse {
  clusterName?: string;
  domain?: string;
  status?: {
    installed?: boolean;
    status?: string;
    namespace?: string;
    endpoints?: { name: string; url: string; description: string }[];
  };
  runtime?: {
    image?: string;
    consolePort?: number;
    proxyPort?: number;
    upstream?: string;
    license?: string;
  };
  connection?: {
    connected?: boolean;
    url?: string;
    status?: string;
    version?: string | null;
    proxyPort?: number;
    error?: string | null;
  };
  cache?: { count?: number; syncedAt?: string; url?: string } | null;
}

interface ArtexFinding {
  id?: string | null;
  title: string;
  severity: string;
  target?: string | null;
  cwe?: string | null;
  evidence?: string | null;
  campaignId?: string | null;
}

interface ArtexCampaign {
  id?: string;
  name?: string;
  target?: string;
  status?: string;
  approvalMode?: string;
}

export default function ArtexPage() {
  const [statusData, setStatusData] = useState<ArtexStatusResponse | null>(null);
  const [campaigns, setCampaigns] = useState<ArtexCampaign[]>([]);
  const [findings, setFindings] = useState<ArtexFinding[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [target, setTarget] = useState('');
  const [scopeText, setScopeText] = useState('');
  const [denyText, setDenyText] = useState('');
  const [llmProvider, setLlmProvider] = useState('ollama');
  const [llmModel, setLlmModel] = useState('qwen2.5-coder');
  const [maxTurns, setMaxTurns] = useState(25);
  const [approvalMode, setApprovalMode] = useState<'human-in-the-loop' | 'auto'>('human-in-the-loop');

  // Promise-chain (not async/await) so the mount effect below performs no
  // synchronous setState — every setState runs in a .then/.catch/.finally
  // callback (react-hooks/set-state-in-effect; same pattern as falco/page).
  // `loading` starts true via useState; handlers re-set it as needed.
  const refreshAll = useCallback(() => {
    return Promise.all([
      fetch('/api/artex/status').then((r) => r.json()),
      fetch('/api/artex/campaigns').then((r) => r.json()),
      fetch('/api/artex/findings').then((r) => r.json())
    ])
      .then(([stRes, campRes, findRes]) => {
        // Surface partial/upstream failures instead of rendering them as
        // Not Installed / Offline / 0 (V06); still show whatever data arrived.
        if (stRes && (stRes.success || stRes.status)) setStatusData(stRes);
        if (campRes && Array.isArray(campRes.campaigns)) setCampaigns(campRes.campaigns);
        if (findRes && Array.isArray(findRes.findings)) setFindings(findRes.findings);
        const problems = [
          stRes?.success === false ? stRes.error || 'status request failed' : null,
          stRes?.degraded ? 'ARTEX degraded or unreachable' : null,
          campRes?.success === false ? campRes.error || 'campaigns request failed' : null,
          findRes?.success === false
            ? findRes.stale ? 'Showing stale cached findings (ARTEX unavailable)' : findRes.error || 'findings request failed'
            : null
        ].filter(Boolean);
        setError(problems.length > 0 ? problems.join('; ') : null);
      })
      .catch(() => {
        setError('Failed to query ARTEX endpoints');
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleSync = async () => {
    setSyncing(true);
    setMessage(null);
    try {
      const res = await fetch('/api/artex/findings?sync=1');
      const data = await res.json();
      if (data.success && !data.cached && !data.synthetic) {
        setFindings(data.findings || []);
        setMessage(`Synced ${data.count ?? 0} ARTEX findings`);
      } else {
        if (Array.isArray(data.findings)) setFindings(data.findings);
        setError(data.error || 'Sync failed (no fresh findings)');
      }
    } catch {
      setError('Sync request failed');
    } finally {
      setSyncing(false);
    }
  };

  const handleLaunch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (approvalMode === 'auto' &&
        !window.confirm('Launch a fully autonomous (auto-approval) pentest campaign against this target?')) {
      return;
    }
    setLaunching(true);
    setError(null);
    setMessage(null);
    try {
      const scope = scopeText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const denyRules = denyText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/artex/campaigns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim(),
          target: target.trim(),
          scope: scope.length > 0 ? scope : undefined,
          denyRules: denyRules.length > 0 ? denyRules : undefined,
          approvalMode,
          maxTurns: Number(maxTurns) || 25,
          llmProvider,
          llmModel
        })
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        setError(data.error || 'Failed to launch campaign');
      } else {
        setMessage(`Campaign '${data.campaign?.name || name}' queued`);
        setName('');
        setTarget('');
        await refreshAll();
      }
    } catch {
      setError('Failed to submit ARTEX campaign');
    } finally {
      setLaunching(false);
    }
  };

  const domain = statusData?.domain || 'vigilante.local';
  const connected = Boolean(statusData?.connection?.connected);

  return (
    <div className="space-y-6 p-6 text-slate-100">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <ShieldAlert className="h-7 w-7 text-rose-400" />
          <div>
            <h1 className="text-2xl font-bold tracking-tight">ARTEX Autonomous Pentest AI</h1>
            <p className="text-sm text-slate-400">
              Self-hosted LLM planner/worker pentesting (BaaRai/ARTEX) with asset graphs and MITM traffic capture
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={`https://artex.${domain}`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium hover:border-cyan-500"
          >
            Console (:8787) <ExternalLink className="h-3.5 w-3.5" />
          </a>
          <button
            onClick={handleSync}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
            Sync Findings
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-950/40 px-4 py-2 text-sm text-rose-200">
          {error}
        </div>
      )}
      {message && (
        <div className="rounded border border-emerald-500/40 bg-emerald-950/40 px-4 py-2 text-sm text-emerald-200">
          {message}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs uppercase text-slate-400">Kubernetes Module</div>
          <div className="mt-1 text-lg font-semibold">
            {loading ? 'Checking...' : statusData?.status?.status || 'Not Installed'}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Namespace: {statusData?.status?.namespace || 'artex'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs uppercase text-slate-400">API Connection</div>
          <div className="mt-1 flex items-center gap-2 text-lg font-semibold">
            {connected ? (
              <>
                <CheckCircle2 className="h-5 w-5 text-emerald-400" /> Connected
              </>
            ) : (
              <>
                <XCircle className="h-5 w-5 text-amber-400" /> Offline
              </>
            )}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {statusData?.connection?.url ? `${statusData.connection.url} (MITM Proxy :${statusData?.runtime?.proxyPort ?? '—'})` : '— (no connection coordinates reported)'}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs uppercase text-slate-400">Evidence Findings</div>
          <div className="mt-1 text-lg font-semibold">{findings.length}</div>
          <div className="mt-1 text-xs text-slate-400">
            Campaigns (total, incl. historical): {campaigns.length}
          </div>
        </div>
      </div>

      <form onSubmit={handleLaunch} className="space-y-4 rounded-lg border border-slate-800 bg-slate-900/60 p-5">
        <h2 className="text-base font-semibold">Launch Guarded Pentest Campaign</h2>
        <div className="grid gap-4 md:grid-cols-2">
          <label className="block text-xs text-slate-300">
            Campaign Name
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="staging-web-audit"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs text-slate-300">
            Primary Target
            <input
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://app.vigilante.local"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs text-slate-300">
            Scope Allowlist (comma-separated)
            <input
              value={scopeText}
              onChange={(e) => setScopeText(e.target.value)}
              placeholder="app.vigilante.local, api.vigilante.local"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs text-slate-300">
            Deny Rules (comma-separated)
            <input
              value={denyText}
              onChange={(e) => setDenyText(e.target.value)}
              placeholder="/logout, /admin/billing"
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs text-slate-300">
            LLM Provider / Model
            <div className="mt-1 flex gap-2">
              <input
                value={llmProvider}
                onChange={(e) => setLlmProvider(e.target.value)}
                className="w-1/3 rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              />
              <input
                value={llmModel}
                onChange={(e) => setLlmModel(e.target.value)}
                className="w-2/3 rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              />
            </div>
          </label>
          <div className="grid grid-cols-2 gap-2">
            <label className="block text-xs text-slate-300">
              Approval Gate
              <select
                value={approvalMode}
                onChange={(e) => setApprovalMode(e.target.value as 'human-in-the-loop' | 'auto')}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              >
                <option value="human-in-the-loop">Human-in-the-Loop</option>
                <option value="auto">Auto</option>
              </select>
            </label>
            <label className="block text-xs text-slate-300">
              Max Turns
              <input
                type="number"
                min={1}
                max={200}
                value={maxTurns}
                onChange={(e) => setMaxTurns(Number(e.target.value))}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
              />
            </label>
          </div>
        </div>
        <button
          type="submit"
          disabled={launching}
          className="inline-flex items-center gap-2 rounded bg-rose-600 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
        >
          <Play className="h-4 w-4" />
          {launching ? 'Starting...' : 'Start ARTEX Campaign'}
        </button>
      </form>

      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-5">
        <h2 className="mb-3 text-base font-semibold">Evidence-Backed Findings</h2>
        {findings.length === 0 ? (
          <p className="text-sm text-slate-400">No ARTEX findings loaded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2 pr-4">Title</th>
                  <th className="py-2 pr-4">Target</th>
                  <th className="py-2 pr-4">CWE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {findings.map((f, idx) => (
                  <tr key={f.id || `${f.title}-${idx}`}>
                    <td className="py-2 pr-4 font-mono text-xs uppercase text-amber-300">{f.severity}</td>
                    <td className="py-2 pr-4 font-medium">{f.title}</td>
                    <td className="py-2 pr-4 font-mono text-xs text-slate-300">{f.target || '—'}</td>
                    <td className="py-2 pr-4 text-xs text-slate-400">{f.cwe || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
