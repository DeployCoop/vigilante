'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Share2,
  Server,
  Key,
  RefreshCw,
} from 'lucide-react';

import { LoadErrorBanner, NoSourceBanner, describeLoadFailure } from '@/components/honest-state';

interface GraphNode {
  id: string;
  label?: string;
  type: string;
  zone?: string;
}

interface BlastRadius {
  riskLevel: string;
  impactScore: number;
  reachableCount: number;
  compromisedBreakdown?: { workloads?: string[]; identities?: string[] };
}

interface GraphData {
  blast?: BlastRadius;
  graph?: { nodes: GraphNode[]; edges: unknown[] };
  shortestPath?: string[];
  // Route flags the default graph synthetic (CDE-7): invented nodes,
  // not federated telemetry. The page must say so.
  synthetic?: boolean;
  dataSource?: string | null;
}

export default function AttackGraphPage() {
  const [graphData, setGraphData] = useState<GraphData | null>(null);
  const [selectedNode, setSelectedNode] = useState<string>('sa-cluster-admin');
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const fetchGraph = useCallback((target: string) => {
    fetch(`/api/graph?target=${encodeURIComponent(target)}`)
      .then(async (res) => {
        const data = await res.json().catch(() => null);
        if (!res.ok || !data || data.success === false) {
          setLoadError(describeLoadFailure(res.status, data, 'Attack graph request failed'));
          setGraphData(null);
        } else {
          setLoadError(null);
          setGraphData(data);
        }
        setLoading(false);
      })
      .catch(() => {
        setLoadError('Attack graph request failed');
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    fetchGraph(selectedNode);
  }, [selectedNode, fetchGraph]);

  const handleSelectNode = (nodeId: string) => {
    setLoading(true);
    setSelectedNode(nodeId);
  };

  const blast = graphData?.blast;
  const nodes = graphData?.graph?.nodes || [];

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-purple-500/10 border border-purple-500/30 text-purple-400">
            <Share2 className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              Composite Attack Graph & Blast-Radius Engine
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-purple-950 border border-purple-800 text-purple-300">
                Multi-Hop Lateral Movement
              </span>
            </h1>
            <p className="text-xs text-slate-400">
              {graphData?.synthetic
                ? 'Sample compromise-traversal graph. No Nmap, Kubernetes RBAC, or BloodHound telemetry is feeding this view yet.'
                : 'Compromise traversal graph over federated Nmap, Kubernetes RBAC, and BloodHound telemetry.'}
            </p>
          </div>
        </div>

        {blast && (
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono">
            <span>Simulated Blast Impact:</span>
            <strong className={`${
              blast.riskLevel === 'CRITICAL' ? 'text-rose-400' :
              blast.riskLevel === 'HIGH' ? 'text-amber-400' : 'text-emerald-400'
            }`}>
              {blast.impactScore}/100 [{blast.riskLevel}]
            </strong>
          </div>
        )}
      </div>

      {loadError && <LoadErrorBanner label="Attack graph" message={loadError} />}
      {!loadError && graphData?.synthetic && (
        <NoSourceBanner message="Synthetic sample graph: the nodes, kill chain, and blast score below are invented for illustration — they are not your cluster's measured exposure." />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Visual Graph View */}
        <div className="lg:col-span-2 rounded-2xl border border-slate-800 bg-[#070a13] p-6 min-h-[500px] flex flex-col justify-between">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400 border-b border-slate-800 pb-3">
            <span>Directional Kill Chain: Attacker ➔ Target Node</span>
            <span>Click any node to evaluate blast radius</span>
          </div>

          <div className="flex-1 flex items-center justify-center p-4 overflow-auto">
            {loading ? (
              <RefreshCw className="w-6 h-6 animate-spin text-purple-400" />
            ) : (
              <div className="flex flex-wrap items-center justify-center gap-4 py-8">
                {nodes.map((n) => {
                  const isSelected = n.id === selectedNode;

                  return (
                    <div
                      key={n.id}
                      onClick={() => handleSelectNode(n.id)}
                      className={`p-4 rounded-xl border text-xs font-mono cursor-pointer transition-all hover:scale-105 ${
                        isSelected
                          ? 'bg-purple-950/60 border-purple-400 shadow-lg shadow-purple-500/20'
                          : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center gap-2 pb-1">
                        {n.type === 'identity' ? (
                          <Key className="w-4 h-4 text-amber-400" />
                        ) : (
                          <Server className="w-4 h-4 text-cyan-400" />
                        )}
                        <span className="font-bold text-white">{n.label || n.id}</span>
                      </div>
                      <div className="text-[10px] text-slate-500">Type: {n.type}</div>
                      <div className="text-[10px] text-slate-400 pt-1">Zone: {n.zone || 'Internal'}</div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Shortest Path Breadcrumb */}
          {graphData?.shortestPath && (
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-xs font-mono">
              <span className="text-slate-500">Shortest Exploit Path to cluster-admin:</span>
              <div className="text-cyan-400 pt-1 flex flex-wrap items-center gap-2">
                {graphData.shortestPath.map((step: string, i: number) => (
                  <React.Fragment key={i}>
                    <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-white font-semibold">
                      {step}
                    </span>
                    {i < graphData.shortestPath.length - 1 && <span className="text-slate-600">➔</span>}
                  </React.Fragment>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Blast Radius Impact Drawer */}
        <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5 space-y-4 font-mono text-xs">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="font-bold text-white text-sm">Blast Radius Assessment</h3>
            <span className="text-slate-400 text-[11px]">Selected: <strong className="text-purple-400">{selectedNode}</strong></span>
          </div>

          {blast ? (
            <div className="space-y-4">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-slate-500">Calculated Impact Score</span>
                <div className="text-2xl font-bold text-white pt-1">
                  {blast.impactScore}/100 <span className="text-xs text-rose-400">[{blast.riskLevel}]</span>
                </div>
              </div>

              <div>
                <span className="text-slate-400 font-semibold">Reachable Downstream Assets ({blast.reachableCount})</span>
                <div className="space-y-1 pt-1.5">
                  {(blast.compromisedBreakdown?.workloads || []).map((w: string, i: number) => (
                    <div key={i} className="p-2 rounded bg-slate-900/60 border border-slate-800 text-[11px] text-slate-300">
                      • Workload: {w}
                    </div>
                  ))}
                  {(blast.compromisedBreakdown?.identities || []).map((id: string, i: number) => (
                    <div key={i} className="p-2 rounded bg-amber-950/20 border border-amber-900 text-[11px] text-amber-300">
                      • Identity: {id}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="text-slate-500 italic">Select a node to calculate blast radius impact</div>
          )}
        </div>
      </div>
    </div>
  );
}
