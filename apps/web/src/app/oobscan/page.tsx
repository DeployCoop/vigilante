'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Cpu,
  Play,
  RefreshCw,
  Server,
  Hash,
} from 'lucide-react';
import { LoadErrorBanner, describeLoadFailure } from '@/components/honest-state';

interface OobTarget {
  value: string;
  label: string;
}

interface OobProfile {
  id: string;
  name: string;
  description: string;
}

interface Bmc {
  ip: string;
  host?: string;
  vendor?: string;
  firmware?: string;
  ipmiVersion?: string;
  hasRedfish?: boolean;
  cipherZero?: boolean;
  rakp?: { user?: string; role?: string; cipher?: string; hashPresent?: boolean }[];
}

// R52: RAKP entries are metadata only — no hashcat line, no hash value.
interface RakpMeta {
  ip?: string;
  host?: string;
  username?: string;
  cipher?: string;
  hashPresent?: boolean;
}

interface OobScan {
  id?: string;
  target?: string;
  timestamp?: string;
  createdAt?: string;
  mtime?: string;
  bmcs?: Bmc[];
  totalBmcs?: number;
  totalRakpHashes?: number;
  // Saved scans carry the counts and hash lines at the top level
  // (listSavedOobScans); a fresh runOobScan result carries them under
  // `parsed` instead. The helpers below read either shape.
  parsed?: {
    bmcs?: Bmc[];
    totalBmcs?: number;
    totalRakpHashes?: number;
    rakpHashes?: RakpMeta[];
  };
  rakpHashes?: RakpMeta[];
}

const scanBmcs = (s: OobScan): Bmc[] => s.bmcs ?? s.parsed?.bmcs ?? [];
const scanBmcCount = (s: OobScan): number => s.totalBmcs ?? s.parsed?.totalBmcs ?? scanBmcs(s).length;
// R52: hash values are never returned, so there are no hash lines to
// copy — metadata only (per-hash ip/host/username/cipher). A fresh
// runOobScan result carries them under `parsed.rakpHashes`; saved scans
// carry per-BMC metadata under `bmcs[].rakp` (their top-level
// `rakpHashes` is always empty).
const scanRakpMeta = (s: OobScan): RakpMeta[] => {
  if (s.parsed?.rakpHashes?.length) return s.parsed.rakpHashes;
  if (s.rakpHashes?.length) return s.rakpHashes;
  return scanBmcs(s).flatMap((b) =>
    (b.rakp || []).map((r) => ({
      ip: b.ip,
      host: b.host,
      username: r.user,
      cipher: r.cipher,
      hashPresent: r.hashPresent,
    })),
  );
};
const scanRakpCount = (s: OobScan): number => s.totalRakpHashes ?? s.parsed?.totalRakpHashes ?? scanRakpMeta(s).length;
const scanTime = (s: OobScan): string | undefined => s.createdAt || s.mtime || s.timestamp;

interface OobData {
  targets: OobTarget[];
  profiles: OobProfile[];
  scans: OobScan[];
}

export default function OobscanPage() {
  const [data, setData] = useState<OobData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [scanning, setScanning] = useState<boolean>(false);
  const [selectedTarget, setSelectedTarget] = useState<string>('127.0.0.1');
  const [customTarget, setCustomTarget] = useState<string>('');
  const [selectedProfile, setSelectedProfile] = useState<string>('standard');
  const [activeScan, setActiveScan] = useState<OobScan | null>(null);

  // Set before the post-scan refetch so the detail pane shows the scan
  // that just finished instead of the previous one.
  const selectNewestRef = useRef(false);

  const fetchOobData = useCallback(() => {
    fetch('/api/oobscan')
      .then(async (res) => {
        const d = await res.json().catch(() => null);
        if (!res.ok || !d || d.success === false) {
          setLoadError(describeLoadFailure(res.status, d, 'OOBscan request failed'));
          setLoading(false);
          return;
        }
        setLoadError(null);
        setData(d);
        // The target list never contains the hardcoded '127.0.0.1'
        // default (it starts with ff02::1); a default outside the list
        // renders a blank select. Fall back to the first real target.
        if (d.targets?.length > 0) {
          setSelectedTarget((prev) => (d.targets.some((t: OobTarget) => t.value === prev) ? prev : d.targets[0].value));
        }
        if (d.scans?.length > 0) {
          if (selectNewestRef.current) {
            selectNewestRef.current = false;
            setActiveScan(d.scans[0]);
          } else {
            setActiveScan((prev) => prev ?? d.scans[0]);
          }
        }
        setLoading(false);
      })
      .catch(() => { setLoadError('OOBscan request failed'); setLoading(false); });
  }, []);

  useEffect(() => {
    fetchOobData();
  }, [fetchOobData]);

  const handleStartScan = async () => {
    const target = customTarget.trim() || selectedTarget;
    setScanning(true);
    try {
      const res = await fetch('/api/oobscan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, profile: selectedProfile })
      });
      const result = await res.json();
      if (result.success) {
        selectNewestRef.current = true;
        fetchOobData();
      }
    } catch (err) {
      console.error(err);
    } finally {
      setScanning(false);
    }
  };

  const targets = data?.targets || [];
  const profiles = data?.profiles || [];
  const scans = data?.scans || [];

  return (
    <div className="space-y-6">
      {loadError && <LoadErrorBanner label="OOBscan" message={loadError} />}

      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              OOBscan BMC & Hardware Security Audit
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950 border border-amber-800 text-amber-300">
                IPMI / Redfish
              </span>
            </h1>
            <p className="text-xs text-slate-400">
              Audit Out-of-Band BMC hardware (iLO, iDRAC, IPMI v1.5/2.0), capture RAKP hashes, and sweep link-local subnets.
            </p>
          </div>
        </div>

        <button
          onClick={() => {
              setLoading(true);
              fetchOobData();
            }}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-xs font-mono text-slate-300 border border-slate-800"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Controls Column */}
        <div className="space-y-4 lg:col-span-1">
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 space-y-4">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
              <Server className="w-4 h-4 text-amber-400" />
              <span>Target & Profiles</span>
            </h2>

            {/* Target Selector */}
            <div className="space-y-2">
              <label className="text-xs font-mono text-slate-400">Target Segment:</label>
              {targets.length > 0 && (
                <select
                  value={selectedTarget}
                  onChange={(e) => setSelectedTarget(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs font-mono text-slate-200 focus:outline-none"
                >
                  {targets.map((t, i: number) => (
                    <option key={i} value={t.value}>
                      {t.label} ({t.value})
                    </option>
                  ))}
                </select>
              )}
              <input
                type="text"
                placeholder="Or custom IP/CIDR (e.g. 192.168.1.0/24)..."
                value={customTarget}
                onChange={(e) => setCustomTarget(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none"
              />
            </div>

            {/* Profile Selector */}
            <div className="space-y-2">
              <label className="text-xs font-mono text-slate-400">Audit Profile:</label>
              <div className="space-y-2">
                {profiles.map((p) => (
                  <label
                    key={p.id}
                    onClick={() => setSelectedProfile(p.id)}
                    className={`block p-3 rounded-lg border cursor-pointer transition-all ${
                      selectedProfile === p.id
                        ? 'bg-amber-950/40 border-amber-500/50 text-white'
                        : 'bg-slate-900/40 border-slate-800 text-slate-400 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-bold font-mono">{p.name}</div>
                    <div className="text-[11px] text-slate-400 pt-1 leading-snug">{p.description}</div>
                  </label>
                ))}
              </div>
            </div>

            {/* Launch Scan */}
            <button
              onClick={handleStartScan}
              disabled={scanning}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:bg-amber-900 text-slate-950 font-semibold text-xs transition-colors shadow-lg shadow-amber-900/20 font-mono"
            >
              {scanning ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  <span>Sweeping BMC Network...</span>
                </>
              ) : (
                <>
                  <Play className="w-4 h-4" />
                  <span>Start BMC Hardware Audit</span>
                </>
              )}
            </button>
          </div>

          {/* Past Scans List */}
          {scans.length > 0 && (
            <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 space-y-3">
              <h3 className="text-xs font-mono font-bold text-slate-400 uppercase">Captured OOB Scans</h3>
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {scans.map((s, idx: number) => (
                  <div
                    key={idx}
                    onClick={() => setActiveScan(s)}
                    className={`p-2.5 rounded-lg border text-xs font-mono cursor-pointer flex items-center justify-between ${
                      activeScan === s ? 'bg-amber-950/40 border-amber-500/50 text-white' : 'bg-slate-900/40 border-slate-800 text-slate-400'
                    }`}
                  >
                    <div>
                      <div className="font-bold text-slate-200">{s.target || 'Subnet'}</div>
                      <div className="text-[10px] text-slate-500">
                        {scanTime(s) ? new Date(scanTime(s) as string).toLocaleString() : 'Recent'}
                      </div>
                    </div>
                    <span className="text-xs font-bold text-amber-400">
                      {scanBmcCount(s)} BMCs
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Display / Telemetry Column */}
        <div className="lg:col-span-2 space-y-4">
          {activeScan ? (
            <div className="space-y-4">
              {/* Scan Stats */}
              <div className="grid grid-cols-3 gap-3 font-mono">
                <div className="p-3 rounded-xl border border-slate-800 bg-slate-950/60 text-center">
                  <div className="text-[10px] text-slate-500 uppercase">Target</div>
                  <div className="text-sm font-bold text-amber-400 pt-0.5">{activeScan.target || '—'}</div>
                </div>
                <div className="p-3 rounded-xl border border-slate-800 bg-slate-950/60 text-center">
                  <div className="text-[10px] text-slate-500 uppercase">BMCs Identified</div>
                  <div className="text-sm font-bold text-white pt-0.5">
                    {scanBmcCount(activeScan)}
                  </div>
                </div>
                <div className="p-3 rounded-xl border border-slate-800 bg-slate-950/60 text-center">
                  <div className="text-[10px] text-slate-500 uppercase">RAKP Hashes</div>
                  <div className="text-sm font-bold text-rose-400 pt-0.5">
                    {scanRakpCount(activeScan)}
                  </div>
                </div>
              </div>

              {/* BMC Details Table */}
              <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden font-mono text-xs">
                <div className="p-3 bg-slate-900/80 border-b border-slate-800 text-slate-400 font-bold uppercase flex items-center justify-between">
                  <span>Discovered Baseboard Management Controllers</span>
                  <span className="text-[10px] text-amber-400">IPMI v1.5 / v2.0 & Redfish</span>
                </div>
                <div className="divide-y divide-slate-800/60">
                  {scanBmcs(activeScan).length === 0 ? (
                    <div className="p-6 text-center text-slate-500">
                      No BMC devices detected on the specified subnet.
                    </div>
                  ) : (
                    scanBmcs(activeScan).map((bmc, idx: number) => (
                      <div key={idx} className="p-4 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-white font-bold text-sm">{bmc.ip}</span>
                          <span className="px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 text-[10px]">
                            {bmc.vendor || 'Generic IPMI'}
                          </span>
                        </div>
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-400 pt-1">
                          <div>Firmware: <span className="text-slate-200">{bmc.firmware || '1.0'}</span></div>
                          <div>IPMI: <span className="text-slate-200">{bmc.ipmiVersion || 'v2.0'}</span></div>
                          <div>Redfish: <span className="text-slate-200">{bmc.hasRedfish ? 'Supported' : 'No'}</span></div>
                          <div>Cipher Suite 0: <span className="text-rose-400 font-bold">{bmc.cipherZero ? 'VULNERABLE' : 'Safe'}</span></div>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* RAKP Hashes Section — metadata only (R52). Hash values
                  are never returned, so there is nothing to copy here;
                  operators use the export_rakp_hashes MCP tool for
                  hashcat input. */}
              <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-3 font-mono text-xs">
                <div className="flex items-center gap-2 text-rose-400 font-bold">
                  <Hash className="w-4 h-4" />
                  <span>Captured RAKP HMAC Hashes — Metadata Only</span>
                </div>
                <p className="text-[11px] text-slate-500">
                  Hash values are not displayed. Use the export_rakp_hashes MCP tool for hashcat input.
                </p>
                <div className="bg-black/60 p-3 rounded-lg border border-slate-900 text-slate-400 text-[11px] max-h-32 overflow-y-auto">
                  {scanRakpMeta(activeScan).length > 0 ? (
                    <div className="space-y-1">
                      {scanRakpMeta(activeScan).map((h, idx: number) => (
                        <div key={idx}>
                          {h.ip || h.host || '—'} · {h.username || '—'} · {h.cipher || '—'} · {h.hashPresent ? 'hash captured' : 'no hash'}
                        </div>
                      ))}
                    </div>
                  ) : (
                    'No RAKP hashes captured in this scan.'
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="h-96 rounded-xl border border-slate-800 bg-slate-950/40 flex flex-col items-center justify-center text-center p-6 space-y-3 font-mono text-xs text-slate-500">
              <Cpu className="w-8 h-8 text-slate-600" />
              <p>No OOB BMC scan selected.</p>
              <p className="text-[11px] text-slate-600">
                Choose a subnet target on the left and start an audit to enumerate IPMI, iLO, and iDRAC controllers.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
