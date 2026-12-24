'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import Image from 'next/image';
import {
  Flag,
  Play,
  Terminal,
  Clock,
  ExternalLink,
  HelpCircle,
  Sparkles,
  BookOpen
} from 'lucide-react';

interface Category {
  id: string;
  name: string;
  icon: string;
}

interface Challenge {
  id: string;
  name: string;
  description: string;
  difficulty: string;
  category: string;
  port?: number;
  protocol?: string;
}

interface Sandbox {
  challengeId: string;
  connectionUrl?: string;
  remainingMinutes?: number;
}

interface MentorResult {
  penaltyPercent: number;
  tierName: string;
  guidance: string;
}

interface CrashDiagnosis {
  signal: string;
  crashType: string;
  faultAddress?: string | null;
  deBruijnOffset: number | null;
  socraticQuestions?: string[];
}

interface ScoreboardEntry {
  rank: number;
  id: string;
  name: string;
  totalScore: number;
  jeopardyScore: number;
  adAttackScore: number;
  adDefenseScore: number;
  adSlaScore: number;
  kothScore: number;
  solvesCount: number;
  lastSolveTimestamp: number;
}

interface ScoreboardSolve {
  teamId: string;
  teamName: string;
  challengeId: string;
  challengeName: string;
  category: string;
  points: number;
  bloodBadge?: string | null;
  timestamp: number;
}

interface ScoreboardMatrixCell {
  solved: boolean;
  badge?: string | null;
  points?: number;
  solveTime?: number;
}

interface ScoreboardMatrix {
  challenges: { id: string; name: string; category: string; points: number }[];
  matrix: {
    teamId: string;
    teamName: string;
    score: number;
    challenges: Record<string, ScoreboardMatrixCell>;
  }[];
}

interface ScoreboardAnnouncement {
  id: string;
  title: string;
  content: string;
  timestamp: string;
}

interface ScoreboardHill {
  id: string;
  name: string;
  currentKing: string | null;
  currentKingName: string | null;
  kingSinceTick: number | null;
  totalReignTicks: number;
  pointsPerTick: number;
}

interface DetectionTrainingEvent {
  label: 'malicious' | 'benign';
  event: Record<string, string | number | boolean | null>;
}

interface DetectionChallenge {
  id: string;
  challengeId: string;
  title: string;
  difficulty: string;
  description: string;
  brief: string;
  synthetic: boolean;
  points: number;
  currentPoints: number;
  solvesCount: number;
  firstBlood: string | null;
  solved: boolean;
  thresholds: { precision: number; recall: number };
  trainingEvents: DetectionTrainingEvent[];
  ruleSkeleton: string;
}

interface DetectionFeedback {
  solved: boolean;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  precision: number;
  recall: number;
  thresholds: { precision: number; recall: number };
}

interface ScoreboardData {
  tournament: {
    id: string;
    title: string;
    state: string;
    activeMode: string;
    startTime: number | null;
    totalTeams: number;
    totalSolves: number;
  };
  leaderboard: ScoreboardEntry[];
  recentSolves: ScoreboardSolve[];
  solveMatrix: ScoreboardMatrix;
  announcements: ScoreboardAnnouncement[];
  koth: { currentTick: number; tickDurationSeconds: number; hills: ScoreboardHill[] };
  ad: { currentTick: number; tickDurationSeconds: number; services: { id: string; name: string; port: number }[] };
  svgChart: string;
}

function formatSolveTime(timestamp: number): string {
  if (!timestamp) return '—';
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default function CTFArenaPage() {
  const [categories, setCategories] = useState<Category[]>([]);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [sandboxes, setSandboxes] = useState<Sandbox[]>([]);
  const [, setLoading] = useState<boolean>(true);
  const [selectedChallenge, setSelectedChallenge] = useState<Challenge | null>(null);

  // Live scoreboard state (GET /api/ctf/scoreboard, polled every 20s).
  // All standings come from the live tournament engine; there is no
  // demo or placeholder data anywhere in this section.
  const [scoreboard, setScoreboard] = useState<ScoreboardData | null>(null);
  const [scoreboardError, setScoreboardError] = useState<string | null>(null);
  const [scoreboardLoading, setScoreboardLoading] = useState<boolean>(true);
  const [scoreboardUpdatedAt, setScoreboardUpdatedAt] = useState<number | null>(null);

  // Flag-submit form state (POST /api/ctf/challenges, the scoring path).
  const [submitChallengeId, setSubmitChallengeId] = useState<string>('');
  const [submitFlag, setSubmitFlag] = useState<string>('');
  const [submitResult, setSubmitResult] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitLoading, setSubmitLoading] = useState<boolean>(false);

  // Operator team-registration state (POST /api/ctf/teams, ctf:manage).
  // The returned token is shown exactly once — it is not stored
  // anywhere retrievable, so the operator copies it for the team here.
  const [regName, setRegName] = useState<string>('');
  const [regEmail, setRegEmail] = useState<string>('');
  const [regMembers, setRegMembers] = useState<string>('');
  const [regResult, setRegResult] = useState<{ teamId: string; teamName: string; token: string } | null>(null);
  const [regError, setRegError] = useState<string | null>(null);
  const [regLoading, setRegLoading] = useState<boolean>(false);
  const [regCopied, setRegCopied] = useState<boolean>(false);

  // Detection-rule challenge state. Public metadata includes labelled
  // training events only; grading feedback is aggregate metrics from the
  // server-side held-out set.
  const [detections, setDetections] = useState<DetectionChallenge[]>([]);
  const [detectionChallengeId, setDetectionChallengeId] = useState<string>('');
  const [detectionRule, setDetectionRule] = useState<string>('');
  const [detectionFeedback, setDetectionFeedback] = useState<DetectionFeedback | null>(null);
  const [detectionResult, setDetectionResult] = useState<string | null>(null);
  const [detectionError, setDetectionError] = useState<string | null>(null);
  const [detectionLoading, setDetectionLoading] = useState<boolean>(false);

  // Socratic Mentor modal state
  const [mentorOpen, setMentorOpen] = useState<boolean>(false);
  const [mentorMode, setMentorMode] = useState<'hint' | 'crash'>('hint');
  const [mentorTier, setMentorTier] = useState<number>(1);
  const [mentorQuestion, setMentorQuestion] = useState<string>('');
  const [mentorResult, setMentorResult] = useState<MentorResult | null>(null);
  const [mentorError, setMentorError] = useState<string | null>(null);
  const [crashLog, setCrashLog] = useState<string>('');
  const [crashDiagnosis, setCrashDiagnosis] = useState<CrashDiagnosis | null>(null);
  const [crashLoading, setCrashLoading] = useState<boolean>(false);
  const [mentorLoading, setMentorLoading] = useState<boolean>(false);


  // Fetch the live scoreboard on mount and poll every 20s. No websocket
  // or SSE exists in this app, so polling is the live-update mechanism.
  // Written with .then() chains (the pods page pattern): setState happens
  // only in promise callbacks, never synchronously in the effect body.
  const fetchScoreboard = useCallback(() => {
    fetch('/api/ctf/scoreboard')
      .then((res) => res.json().then((data) => ({ res, data })))
      .then(({ res, data }) => {
        if (!res.ok || !data.success) {
          setScoreboardError(data.error || `Scoreboard request failed (${res.status})`);
        } else {
          setScoreboard(data as ScoreboardData);
          setScoreboardError(null);
          setScoreboardUpdatedAt(Date.now());
        }
        setScoreboardLoading(false);
      })
      .catch(() => {
        setScoreboardError('Scoreboard unavailable — could not reach the API');
        setScoreboardLoading(false);
      });
  }, []);

  useEffect(() => {
    fetchScoreboard();
    const timer = setInterval(fetchScoreboard, 20000);
    return () => clearInterval(timer);
  }, [fetchScoreboard]);

  const handleSubmitFlag = async () => {
    if (!submitChallengeId || !submitFlag.trim()) return;
    setSubmitLoading(true);
    setSubmitResult(null);
    setSubmitError(null);
    try {
      const res = await fetch('/api/ctf/challenges', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: submitChallengeId, flag: submitFlag.trim() })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setSubmitResult(`Flag accepted — ${data.points ?? 0} points for ${data.teamName || 'your team'} on ${submitChallengeId}`);
        setSubmitFlag('');
        // Standings change on a solve: refresh immediately, don't wait
        // for the next 20s poll.
        fetchScoreboard();
      } else {
        setSubmitError(data.error || `Flag submission failed (${res.status})`);
      }
    } catch {
      setSubmitError('Flag submission failed — could not reach the API');
    } finally {
      setSubmitLoading(false);
    }
  };

  const handleSubmitDetectionRule = async () => {
    if (!detectionChallengeId || !detectionRule.trim()) return;
    setDetectionLoading(true);
    setDetectionResult(null);
    setDetectionError(null);
    setDetectionFeedback(null);
    try {
      const res = await fetch('/api/ctf/challenges', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: detectionChallengeId, rule: detectionRule })
      });
      const data = await res.json();
      if (data.feedback) {
        setDetectionFeedback(data.feedback as DetectionFeedback);
      }
      if (res.ok && data.success) {
        setDetectionResult(`Detection rule accepted — ${data.points ?? 0} points for ${data.teamName || 'your team'}`);
        fetchScoreboard();
      } else {
        setDetectionError(data.reason || data.error || `Detection rule submission failed (${res.status})`);
      }
    } catch {
      setDetectionError('Detection rule submission failed — could not reach the API');
    } finally {
      setDetectionLoading(false);
    }
  };

  const handleRegisterTeam = async () => {
    if (!regName.trim()) return;
    setRegLoading(true);
    setRegResult(null);
    setRegError(null);
    setRegCopied(false);
    try {
      const members = regMembers.split(',').map((m) => m.trim()).filter(Boolean);
      const res = await fetch('/api/ctf/teams', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: regName.trim(),
          email: regEmail.trim() || undefined,
          members
        })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setRegResult({ teamId: data.team.id, teamName: data.team.name, token: data.token });
        setRegName('');
        setRegEmail('');
        setRegMembers('');
        fetchScoreboard();
      } else if (res.status === 401 || res.status === 403) {
        setRegError('Registration requires operator permission (ctf:manage).');
      } else {
        setRegError(data.error || `Team registration failed (${res.status})`);
      }
    } catch {
      setRegError('Team registration failed — could not reach the API');
    } finally {
      setRegLoading(false);
    }
  };

  const handleCopyToken = async () => {
    if (!regResult) return;
    try {
      await navigator.clipboard.writeText(regResult.token);
      setRegCopied(true);
    } catch {
      setRegCopied(false);
    }
  };

  // Fetch challenges and active sandboxes
  useEffect(() => {
    fetch('/api/ctf/challenges')
      .then((res) => res.json())
      .then((data) => {
        setCategories(data.categories || []);
        setChallenges(data.challenges || []);
        const loadedDetections = (data.detections || []) as DetectionChallenge[];
        setDetections(loadedDetections);
        if (loadedDetections.length > 0) {
          setDetectionChallengeId((current) => current || loadedDetections[0].challengeId);
          setDetectionRule((current) => current || loadedDetections[0].ruleSkeleton || '');
        }
        setLoading(false);
      })
      .catch(() => setLoading(false));

    fetch('/api/ctf/sandboxes')
      .then((res) => res.json())
      .then((data) => setSandboxes(data.sandboxes || []))
      .catch(() => {});
  }, []);

  const handleSpawnSandbox = async (challengeId: string) => {
    try {
      const res = await fetch('/api/ctf/sandboxes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId, teamId: 'web-operator', ttlMinutes: 30 })
      });
      const data = await res.json();
      if (data.success) {
        // Refresh sandboxes
        const listRes = await fetch('/api/ctf/sandboxes');
        const listData = await listRes.json();
        setSandboxes(listData.sandboxes || []);
      }
    } catch {
      // Ignore
    }
  };

  const handleAskMentor = async () => {
    setMentorLoading(true);
    setMentorError(null);
    try {
      const res = await fetch('/api/ctf/mentor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'hint',
          tier: mentorTier,
          userQuery: mentorQuestion,
          challengeId: selectedChallenge?.id
        })
      });
      const data = await res.json();
      if (res.ok && data.success && data.hint) {
        setMentorResult(data.hint);
      } else {
        setMentorResult(null);
        setMentorError(data.error || 'Mentor request failed');
      }
    } catch {
      setMentorResult(null);
      setMentorError('Mentor request failed');
    } finally {
      setMentorLoading(false);
    }
  };

  const handleDiagnoseCrash = async () => {
    if (!crashLog.trim()) return;
    setCrashLoading(true);
    setMentorError(null);
    try {
      const res = await fetch('/api/ctf/mentor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'crash',
          crashLog,
          challengeId: selectedChallenge?.id
        })
      });
      const data = await res.json();
      if (res.ok && data.success && data.diagnosis) {
        setCrashDiagnosis(data.diagnosis);
      } else {
        setCrashDiagnosis(null);
        setMentorError(data.error || 'Crash analysis failed');
      }
    } catch {
      setCrashDiagnosis(null);
      setMentorError('Crash analysis request failed');
    } finally {
      setCrashLoading(false);
    }
  };


  const filteredChals = challenges.filter((c) => {
    if (activeCategory === 'all') return true;
    return c.category === activeCategory;
  });
  const selectedDetection = detections.find((d) => d.challengeId === detectionChallengeId) || detections[0] || null;

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
            <Flag className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white flex items-center gap-2">
              kCTF Cyber Range & Arena
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950 border border-amber-800 text-amber-300">
                Jeopardy · Attack-Defense · KotH
              </span>
            </h1>
            <p className="text-xs text-slate-400">
              Ephemeral pod sandboxes running in Kubernetes namespace <code>ctf-sandboxes</code> with automated Traefik ingress routing.
            </p>
          </div>
        </div>

        {/* Actions & Active Sandboxes Badge */}
        <div className="flex items-center gap-2">
          <Link
            href="/event"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-500/30 text-cyan-300 text-xs font-mono transition-colors"
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>Player Guide & Tools</span>
          </Link>
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono">
            <Clock className="w-4 h-4 text-cyan-400" />
            <span>Active Sandboxes: <strong className="text-white">{sandboxes.length}/3</strong></span>
          </div>
        </div>
      </div>

      {/* Live Scoreboard — standings from GET /api/ctf/scoreboard, polled every 20s */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-5 space-y-4">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            🏆 Live Scoreboard
            {scoreboard && (
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300">
                {scoreboard.tournament.state} · {scoreboard.tournament.activeMode}
              </span>
            )}
          </h2>
          <span className="text-[11px] font-mono text-slate-500">
            {scoreboardUpdatedAt
              ? `Updated ${new Date(scoreboardUpdatedAt).toLocaleTimeString()} · refreshes every 20s`
              : 'Polling every 20s'}
          </span>
        </div>

        {scoreboardLoading && !scoreboard && !scoreboardError && (
          <p className="text-xs font-mono text-slate-400">Loading scoreboard…</p>
        )}

        {scoreboardError && (
          <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs">
            Scoreboard unavailable: {scoreboardError}
          </div>
        )}

        {scoreboard && scoreboard.tournament.totalTeams === 0 && (
          <p className="text-xs font-mono text-slate-400">
            No tournament running — no teams have registered yet. Standings will appear here once teams register and solves are scored.
          </p>
        )}

        {scoreboard && scoreboard.tournament.totalTeams > 0 && (
          <>
            <div className="flex flex-wrap gap-4 text-xs font-mono text-slate-400">
              <span>Teams: <strong className="text-white">{scoreboard.tournament.totalTeams}</strong></span>
              <span>Solves: <strong className="text-white">{scoreboard.tournament.totalSolves}</strong></span>
              <span>AD tick: <strong className="text-white">#{scoreboard.ad.currentTick}</strong></span>
              <span>KoTH tick: <strong className="text-white">#{scoreboard.koth.currentTick}</strong></span>
              {scoreboard.koth.hills.map((hill) => (
                <span key={hill.id}>
                  👑 {hill.name}: <strong className="text-amber-300">{hill.currentKingName || 'Unclaimed'}</strong>
                  {hill.currentKingName && ` (${hill.totalReignTicks} ticks)`}
                </span>
              ))}
            </div>

            {/* Leaderboard */}
            <div className="overflow-x-auto">
              <table className="w-full text-xs font-mono">
                <thead>
                  <tr className="text-left text-slate-500 border-b border-slate-800">
                    <th className="py-1.5 pr-3">#</th>
                    <th className="py-1.5 pr-3">Team</th>
                    <th className="py-1.5 pr-3 text-right">Total</th>
                    <th className="py-1.5 pr-3 text-right">Jeopardy</th>
                    <th className="py-1.5 pr-3 text-right">AD Atk</th>
                    <th className="py-1.5 pr-3 text-right">AD Def</th>
                    <th className="py-1.5 pr-3 text-right">AD SLA</th>
                    <th className="py-1.5 pr-3 text-right">KoTH</th>
                    <th className="py-1.5 pr-3 text-right">Solves</th>
                    <th className="py-1.5 text-right">Last Solve</th>
                  </tr>
                </thead>
                <tbody>
                  {scoreboard.leaderboard.map((entry) => (
                    <tr key={entry.id} className="border-b border-slate-800/60 text-slate-300">
                      <td className="py-1.5 pr-3 text-slate-500">{entry.rank}</td>
                      <td className="py-1.5 pr-3 font-bold text-white">{entry.name}</td>
                      <td className="py-1.5 pr-3 text-right font-bold text-amber-300">{entry.totalScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.jeopardyScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.adAttackScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.adDefenseScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.adSlaScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.kothScore}</td>
                      <td className="py-1.5 pr-3 text-right">{entry.solvesCount}</td>
                      <td className="py-1.5 text-right">{formatSolveTime(entry.lastSolveTimestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Score curves (SVG from the scoreboard API, rendered unoptimized — it is already a finished image) */}
            {scoreboard.svgChart && (
              <div className="overflow-x-auto">
                <Image
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(scoreboard.svgChart)}`}
                  alt="Score progression over time"
                  width={720}
                  height={260}
                  unoptimized
                  className="max-w-full"
                />
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Recent solves */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-300 font-mono">Recent Solves</h3>
                {scoreboard.recentSolves.length === 0 ? (
                  <p className="text-xs font-mono text-slate-500">No solves yet.</p>
                ) : (
                  <ul className="space-y-1 text-xs font-mono text-slate-300">
                    {scoreboard.recentSolves.map((solve, i) => (
                      <li key={`${solve.teamId}-${solve.challengeId}-${solve.timestamp}-${i}`} className="flex items-center justify-between gap-2">
                        <span className="truncate">
                          <strong className="text-white">{solve.teamName}</strong> solved{' '}
                          <span className="text-cyan-300">{solve.challengeName}</span>
                          {solve.bloodBadge ? ` ${solve.bloodBadge}` : ''}
                        </span>
                        <span className="shrink-0 text-amber-300">+{solve.points} · {formatSolveTime(solve.timestamp)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Announcements */}
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-300 font-mono">Announcements</h3>
                {scoreboard.announcements.length === 0 ? (
                  <p className="text-xs font-mono text-slate-500">No announcements.</p>
                ) : (
                  <ul className="space-y-1.5 text-xs font-mono text-slate-300">
                    {scoreboard.announcements.map((ann) => (
                      <li key={ann.id}>
                        <strong className="text-white">{ann.title}</strong>
                        <span className="text-slate-400"> — {ann.content}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            {/* Solve matrix */}
            {scoreboard.solveMatrix.matrix.length > 0 && scoreboard.solveMatrix.challenges.length > 0 && (
              <div className="space-y-2">
                <h3 className="text-xs font-bold text-slate-300 font-mono">Solve Matrix</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs font-mono">
                    <thead>
                      <tr className="text-left text-slate-500 border-b border-slate-800">
                        <th className="py-1.5 pr-3">Team</th>
                        {scoreboard.solveMatrix.challenges.map((chal) => (
                          <th key={chal.id} className="py-1.5 pr-3 text-center" title={chal.name}>{chal.id}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {scoreboard.solveMatrix.matrix.map((row) => (
                        <tr key={row.teamId} className="border-b border-slate-800/60 text-slate-300">
                          <td className="py-1.5 pr-3 font-bold text-white">{row.teamName}</td>
                          {scoreboard.solveMatrix.challenges.map((chal) => {
                            const cell = row.challenges[chal.id];
                            return (
                              <td key={chal.id} className="py-1.5 pr-3 text-center">
                                {cell?.solved ? (
                                  <span className="text-emerald-400" title={`${cell.points ?? 0} pts`}>
                                    {cell.badge || '✔'}
                                  </span>
                                ) : (
                                  <span className="text-slate-700">·</span>
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </>
        )}

        {/* Flag submit — the scoring path (POST /api/ctf/challenges) */}
        <div className="pt-3 border-t border-slate-800/80 space-y-2">
          <h3 className="text-xs font-bold text-slate-300 font-mono">Submit a Flag</h3>
          <div className="flex flex-col sm:flex-row gap-2">
            <select
              value={submitChallengeId}
              onChange={(e) => setSubmitChallengeId(e.target.value)}
              className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-amber-500"
            >
              <option value="">Select a challenge…</option>
              {challenges.map((chal) => (
                <option key={chal.id} value={chal.id}>{chal.name} ({chal.id})</option>
              ))}
            </select>
            <input
              value={submitFlag}
              onChange={(e) => setSubmitFlag(e.target.value)}
              placeholder="VIGILANTE{...}"
              className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-amber-500"
            />
            <button
              onClick={handleSubmitFlag}
              disabled={submitLoading || !submitChallengeId || !submitFlag.trim()}
              className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs font-mono transition-colors disabled:opacity-50"
            >
              {submitLoading ? 'Submitting…' : 'Submit Flag'}
            </button>
          </div>
          {submitResult && (
            <div className="p-3 rounded-xl border border-emerald-800 bg-emerald-950/40 text-emerald-300 font-mono text-xs">
              {submitResult}
            </div>
          )}
          {submitError && (
            <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs">
              {submitError}
            </div>
          )}
        </div>

        {/* Operator team registration (POST /api/ctf/teams, ctf:manage).
            The token in the success panel is shown exactly once. */}
        <div className="pt-3 border-t border-slate-800/80 space-y-2">
          <h3 className="text-xs font-bold text-slate-300 font-mono">Register a Team (operator)</h3>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              value={regName}
              onChange={(e) => setRegName(e.target.value)}
              placeholder="Team name"
              maxLength={64}
              className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-amber-500"
            />
            <input
              value={regEmail}
              onChange={(e) => setRegEmail(e.target.value)}
              placeholder="Contact email (optional)"
              className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-amber-500"
            />
            <input
              value={regMembers}
              onChange={(e) => setRegMembers(e.target.value)}
              placeholder="Members, comma-separated (optional)"
              className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-amber-500"
            />
            <button
              onClick={handleRegisterTeam}
              disabled={regLoading || !regName.trim()}
              className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs font-mono transition-colors disabled:opacity-50"
            >
              {regLoading ? 'Registering…' : 'Register Team'}
            </button>
          </div>
          {regResult && (
            <div className="p-3 rounded-xl border border-emerald-800 bg-emerald-950/40 text-emerald-300 font-mono text-xs space-y-2">
              <div>Team <span className="font-bold">{regResult.teamName}</span> registered ({regResult.teamId}).</div>
              <div className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
                <code className="flex-1 break-all bg-slate-950/60 border border-emerald-900 rounded-lg px-3 py-2">{regResult.token}</code>
                <button
                  onClick={handleCopyToken}
                  className="px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs font-mono transition-colors"
                >
                  {regCopied ? 'Copied' : 'Copy token'}
                </button>
              </div>
              <div className="text-emerald-400/80">This token is shown once and cannot be retrieved later — hand it to the team now.</div>
            </div>
          )}
          {regError && (
            <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs">
              {regError}
            </div>
          )}
        </div>
      </div>

      {/* Detection-rule challenges — public brief/training data from
          GET /api/ctf/challenges; held-out grading stays server-side. */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-5 space-y-4">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
          <h2 className="text-base font-bold text-white">🛡️ Detection Rule Challenges</h2>
          {selectedDetection && (
            <span className="text-[11px] font-mono text-slate-400">
              {selectedDetection.currentPoints} pts · precision ≥ {selectedDetection.thresholds.precision} · recall ≥ {selectedDetection.thresholds.recall}
              {selectedDetection.solved ? ' · solved' : ''}
            </span>
          )}
        </div>

        {detections.length === 0 ? (
          <p className="text-xs font-mono text-slate-400">No detection challenges are currently loaded.</p>
        ) : (
          <>
            <select
              value={selectedDetection?.challengeId || ''}
              onChange={(e) => {
                const next = detections.find((d) => d.challengeId === e.target.value);
                setDetectionChallengeId(e.target.value);
                setDetectionRule(next?.ruleSkeleton || '');
                setDetectionFeedback(null);
                setDetectionResult(null);
                setDetectionError(null);
              }}
              className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-emerald-500"
            >
              {detections.map((detection) => (
                <option key={detection.challengeId} value={detection.challengeId}>
                  {detection.title} ({detection.difficulty}, {detection.currentPoints} pts)
                </option>
              ))}
            </select>

            {selectedDetection && (
              <>
                <div className="space-y-2">
                  <p className="text-xs text-slate-300 leading-relaxed">{selectedDetection.description}</p>
                  <div className="text-xs text-slate-400 leading-relaxed whitespace-pre-wrap">{selectedDetection.brief}</div>
                  <p className="text-[11px] font-mono text-slate-500">
                    Synthetic training data · {selectedDetection.solvesCount} solve(s)
                    {selectedDetection.firstBlood ? ` · first blood: ${selectedDetection.firstBlood}` : ''}
                  </p>
                </div>

                <div className="space-y-2">
                  <h3 className="text-xs font-bold text-slate-300 font-mono">Labelled Training Events</h3>
                  <div className="overflow-x-auto border border-slate-800 rounded-lg">
                    <table className="w-full text-[11px] font-mono">
                      <thead>
                        <tr className="text-left text-slate-500 border-b border-slate-800">
                          <th className="py-1.5 px-2">Label</th>
                          <th className="py-1.5 px-2">Event</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedDetection.trainingEvents.map((entry, index) => (
                          <tr key={`${entry.label}-${index}`} className="border-b border-slate-800/60 text-slate-300 align-top">
                            <td className={`py-1.5 px-2 font-bold ${entry.label === 'malicious' ? 'text-rose-300' : 'text-emerald-300'}`}>
                              {entry.label}
                            </td>
                            <td className="py-1.5 px-2">
                              <code className="whitespace-pre-wrap break-all">{JSON.stringify(entry.event)}</code>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="space-y-2">
                  <label className="text-xs font-bold text-slate-300 font-mono" htmlFor="detection-rule-editor">
                    Sigma-subset YAML rule
                  </label>
                  <textarea
                    id="detection-rule-editor"
                    value={detectionRule}
                    onChange={(e) => setDetectionRule(e.target.value)}
                    maxLength={16384}
                    spellCheck={false}
                    className="w-full h-72 bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-200 outline-none focus:border-emerald-500"
                  />
                  <button
                    onClick={handleSubmitDetectionRule}
                    disabled={detectionLoading || !detectionChallengeId || !detectionRule.trim()}
                    className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs font-mono transition-colors disabled:opacity-50"
                  >
                    {detectionLoading ? 'Grading…' : 'Submit Detection Rule'}
                  </button>
                </div>
              </>
            )}

            {detectionFeedback && (
              <div className="p-3 rounded-xl border border-cyan-800 bg-cyan-950/40 text-cyan-200 font-mono text-xs space-y-1">
                <div className="font-bold">Held-out aggregate feedback</div>
                <div>
                  TP {detectionFeedback.truePositives} · FP {detectionFeedback.falsePositives} · FN {detectionFeedback.falseNegatives} · TN {detectionFeedback.trueNegatives}
                </div>
                <div>
                  Precision {detectionFeedback.precision.toFixed(3)} / {detectionFeedback.thresholds.precision} · Recall {detectionFeedback.recall.toFixed(3)} / {detectionFeedback.thresholds.recall}
                </div>
              </div>
            )}
            {detectionResult && (
              <div className="p-3 rounded-xl border border-emerald-800 bg-emerald-950/40 text-emerald-300 font-mono text-xs">
                {detectionResult}
              </div>
            )}
            {detectionError && (
              <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs">
                {detectionError}
              </div>
            )}
          </>
        )}
      </div>

      {/* Category Filter Pills */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800/80 pb-3">
        <button
          onClick={() => setActiveCategory('all')}
          className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
            activeCategory === 'all'
              ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-white border border-slate-800'
          }`}
        >
          All Categories ({challenges.length})
        </button>
        {categories.map((cat) => (
          <button
            key={cat.id}
            onClick={() => setActiveCategory(cat.id)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono flex items-center gap-1.5 transition-colors ${
              activeCategory === cat.id
                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-slate-800'
            }`}
          >
            <span>{cat.icon}</span>
            <span>{cat.name}</span>
          </button>
        ))}
      </div>

      {/* Challenges Grid & Active Sandbox List */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {filteredChals.map((chal) => {
          const activeSbx = sandboxes.find((s) => s.challengeId === chal.id);

          return (
            <div
              key={chal.id}
              className="p-5 rounded-xl border border-slate-800 bg-slate-950/70 flex flex-col justify-between space-y-4 hover:border-slate-700 transition-all group"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                    chal.difficulty === 'Easy' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                    chal.difficulty === 'Medium' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                    'bg-rose-950 text-rose-300 border border-rose-800'
                  }`}>
                    {chal.difficulty}
                  </span>
                  <span className="text-xs font-mono text-cyan-400">{chal.protocol}:{chal.port}</span>
                </div>

                <h3 className="text-base font-bold text-white group-hover:text-amber-400 transition-colors">
                  {chal.name}
                </h3>
                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {chal.description}
                </p>
              </div>

              {/* Active Sandbox info or Launch button */}
              <div className="pt-3 border-t border-slate-800/80 space-y-2">
                {activeSbx ? (
                  <div className="space-y-1.5 p-2.5 rounded-lg bg-cyan-950/30 border border-cyan-800/60 text-xs font-mono">
                    <div className="flex items-center justify-between text-cyan-300 font-bold">
                      <span className="flex items-center gap-1.5">
                        <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse"></span>
                        ONLINE
                      </span>
                      <span>TTL: {activeSbx.remainingMinutes || 30}m</span>
                    </div>
                    <a
                      href={activeSbx.connectionUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-[11px] text-cyan-400 hover:underline flex items-center gap-1 truncate"
                    >
                      <ExternalLink className="w-3 h-3 shrink-0" />
                      <span className="truncate">{activeSbx.connectionUrl}</span>
                    </a>
                  </div>
                ) : (
                  <button
                    onClick={() => handleSpawnSandbox(chal.id)}
                    className="w-full flex items-center justify-center gap-2 py-2 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 text-amber-400 border border-amber-500/30 text-xs font-mono font-semibold transition-colors"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>Spawn Isolated Pod</span>
                  </button>
                )}

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      setSelectedChallenge(chal);
                      setMentorMode('hint');
                      setMentorError(null);
                      setMentorOpen(true);
                    }}
                    className="flex-1 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300 flex items-center justify-center gap-1 transition-colors"
                  >
                    <HelpCircle className="w-3 h-3 text-cyan-400" />
                    <span>Socratic Hint</span>
                  </button>
                  <button
                    onClick={() => {
                      setSelectedChallenge(chal);
                      setMentorMode('crash');
                      setCrashDiagnosis(null);
                      setMentorError(null);
                      setMentorOpen(true);
                    }}
                    className="flex-1 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-slate-300 flex items-center justify-center gap-1 transition-colors"
                  >
                    <Terminal className="w-3 h-3 text-purple-400" />
                    <span>Crash Triage</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Socratic Mentor Modal / Drawer */}
      {mentorOpen && selectedChallenge && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-xl bg-slate-950 border border-slate-800 rounded-2xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Sparkles className="w-5 h-5 text-cyan-400" />
                <h3 className="font-bold text-white text-base">
                  {mentorMode === 'crash'
                    ? `Crash Triage: ${selectedChallenge.name}`
                    : `3-Tier Socratic AI Mentor: ${selectedChallenge.name}`}
                </h3>
              </div>
              <button
                onClick={() => setMentorOpen(false)}
                className="text-slate-400 hover:text-white"
              >
                ✕
              </button>
            </div>

            {mentorError && (
              <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs">
                {mentorError}
              </div>
            )}

            {mentorMode === 'crash' ? (
              <>
                <div className="space-y-1">
                  <label className="text-xs font-mono text-slate-400">Paste the crash log or GDB dump to triage:</label>
                  <textarea
                    value={crashLog}
                    onChange={(e) => setCrashLog(e.target.value)}
                    placeholder="e.g. Program received signal SIGSEGV, Segmentation fault."
                    className="w-full h-32 bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-200 outline-none focus:border-purple-500"
                  />
                </div>

                <button
                  onClick={handleDiagnoseCrash}
                  disabled={crashLoading || !crashLog.trim()}
                  className="w-full py-2.5 rounded-lg bg-purple-500 hover:bg-purple-400 text-slate-950 font-bold text-xs font-mono transition-colors disabled:opacity-50"
                >
                  {crashLoading ? 'Analyzing Crash…' : 'Diagnose Crash'}
                </button>

                {crashDiagnosis && (
                  <div className="p-4 rounded-xl bg-slate-900/80 border border-purple-800/50 space-y-2 text-xs font-mono">
                    <div className="text-purple-400 font-bold flex items-center justify-between">
                      <span>Signal: {crashDiagnosis.signal}</span>
                      <span>Type: {crashDiagnosis.crashType}</span>
                    </div>
                    <div className="text-slate-300">
                      Fault Address: <code className="text-cyan-400">{crashDiagnosis.faultAddress || 'N/A'}</code>
                    </div>
                    {crashDiagnosis.deBruijnOffset !== null && (
                      <div className="text-emerald-400">
                        ✔ Exact Cyclic Offset: {crashDiagnosis.deBruijnOffset} bytes
                      </div>
                    )}
                    {(crashDiagnosis.socraticQuestions || []).length > 0 && (
                      <div className="pt-1 space-y-1">
                        {(crashDiagnosis.socraticQuestions || []).map((q: string, i: number) => (
                          <div key={i} className="p-2 rounded bg-slate-950 border border-slate-800 text-slate-400">
                            ❓ {q}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </>
            ) : (
              <>
                {/* Tier Selector */}
                <div className="grid grid-cols-3 gap-2 text-xs font-mono">
                  {[
                    { tier: 1, name: 'Tier 1: Recon', penalty: '0% Penalty' },
                    { tier: 2, name: 'Tier 2: Probes', penalty: '10% Penalty' },
                    { tier: 3, name: 'Tier 3: Tools', penalty: '25% Penalty' }
                  ].map((t) => (
                    <button
                      key={t.tier}
                      onClick={() => setMentorTier(t.tier)}
                      className={`p-2.5 rounded-lg border text-center transition-colors ${
                        mentorTier === t.tier
                          ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50'
                          : 'bg-slate-900 border-slate-800 text-slate-400'
                      }`}
                    >
                      <div className="font-bold">{t.name}</div>
                      <div className="text-[10px] text-slate-500">{t.penalty}</div>
                    </button>
                  ))}
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-mono text-slate-400">Describe what you observe or where you are stuck:</label>
                  <textarea
                    value={mentorQuestion}
                    onChange={(e) => setMentorQuestion(e.target.value)}
                    placeholder="e.g. When I send a format string, what register holds the parameter?"
                    className="w-full h-20 bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-200 outline-none focus:border-cyan-500"
                  />
                </div>

                <button
                  onClick={handleAskMentor}
                  disabled={mentorLoading}
                  className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs font-mono transition-colors disabled:opacity-50"
                >
                  {mentorLoading ? 'Querying Socratic Engine...' : 'Unlock Socratic Guidance'}
                </button>

                {mentorResult && (
                  <div className="p-4 rounded-xl bg-slate-900/80 border border-cyan-800/50 space-y-2 text-xs font-mono">
                    <div className="text-cyan-400 font-bold flex items-center justify-between">
                      <span>Mentor Insight (Penalty: {mentorResult.penaltyPercent}%)</span>
                      <span>{mentorResult.tierName}</span>
                    </div>
                    <div className="text-slate-300 leading-relaxed whitespace-pre-wrap">
                      {mentorResult.guidance}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
