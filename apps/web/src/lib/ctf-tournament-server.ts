import fs from 'node:fs/promises';
import fsSync from 'node:fs';
import path from 'node:path';
import { TournamentEngine, TOURNAMENT_STATES } from 'vigilante_lib/engine/tournament.js';
import { publicChallengeTemplates } from 'vigilante_lib/engine/kctf.js';
import { writeTournamentStateFile } from 'vigilante_lib/engine/tournament-state.js';
import { ensureHuntSeed, listHunts, loadHuntManifest } from 'vigilante_lib/engine/hunt.js';
import {
  listDetectionChallenges,
  loadDetectionChallenge
} from 'vigilante_lib/engine/detection.js';
import { buildAiCtfChallengeCatalog } from 'vigilante_lib/engine/redairange.js';
import { getVigilanteConfigDir, resolveCtfFlagSecret } from 'vigilante_lib/engine/config.js';
import { errorMessage } from '@/lib/envelope';

/**
 * Challenge template as consumed by the web CTF routes: the kCTF template
 * set (packages/vigilante_lib/src/engine/kctf.js) plus the RedAiRange
 * AI-CTF catalog (buildAiCtfChallengeCatalog in redairange.js). The catalog
 * entries carry source/owaspLlm/mitreAtlas. Templates are the redacted
 * public view — no defaultFlag/flag material is seeded (R13/R29); flags
 * are dynamic per team.
 */
export interface ChallengeTemplateView {
  id: string;
  name: string;
  category: string;
  difficulty: string;
  port: number;
  protocol: string;
  serviceType: string;
  description: string;
  hints?: string[];
  source?: string;
  owaspLlm?: string[];
  mitreAtlas?: string[];
}

let cachedEngine: TournamentEngine | null = null;

function getTournamentStateFile(): string {
  return path.join(getVigilanteConfigDir(), 'ctf-tournament.json');
}

export async function getTournamentEngine(): Promise<TournamentEngine> {
  const secretKey = resolveCtfFlagSecret();
  if (cachedEngine) {
    cachedEngine.secretKey = secretKey;
    return cachedEngine;
  }

  const engine = new TournamentEngine({
    id: 'vigilante-kctf-arena',
    title: 'Vigilante kCTF Cyber Range Tournament',
    secretKey
  });

  // Seed default challenge templates (kCTF + RedAiRange AI-CTF bridge)
  const allTemplates: ChallengeTemplateView[] = [
    ...publicChallengeTemplates(),
    ...buildAiCtfChallengeCatalog()
  ];
  for (const chal of allTemplates) {
    try {
      engine.addChallenge({
        id: chal.id,
        name: chal.name,
        category: chal.category,
        difficulty: chal.difficulty,
        port: chal.port,
        protocol: chal.protocol,
        defaultFlag: null,
        isDynamicFlag: true,
        description: chal.description,
        hints: chal.hints || [],
        wave: 1
      });
    } catch {
      // Challenge may already be registered
    }
  }

  // Seeded hunt IOCs: ensure this event has a hunt seed before any hunt
  // registers, so answer keys and served dataset evidence derive the
  // same per-event IOCs on every surface (web, CLI, MCP) and across
  // restarts. Env VIGILANTE_HUNT_SEED wins; an empty env value forces
  // unseeded canonical; otherwise a seed is generated once and persisted
  // to <configDir>/ctf-hunt-seed.json (0600). The seed itself never
  // enters tournament state, metadata, or any API response. A corrupt
  // seed file fails loud in the log and hunts are skipped below rather
  // than silently reverting to canonical answers.
  try {
    ensureHuntSeed();
  } catch (err) {
    console.warn('[tournament] Hunt seed unavailable:', errorMessage(err));
  }

  // Seed built-in hunt scenarios (static telemetry investigations):
  // each finding registers as a tournament challenge worth
  // HUNT_FINDING_POINTS. Registration runs before the state restore
  // below, so saved solve counts for hunt findings restore by id like
  // any other challenge. A hunt whose manifest fails to load is skipped
  // with a warning — one broken hunt must not keep the arena down.
  for (const meta of await listHunts()) {
    try {
      engine.registerHunt(await loadHuntManifest(meta.id));
    } catch (err) {
      console.warn('[tournament] Could not load hunt', meta.id, errorMessage(err));
    }
  }

  // Seed detection-rule challenges. Definitions (including held-out
  // events) stay server-side in the engine; only public metadata is
  // served by the challenges route. Registration runs before state
  // restore so saved solve counts restore by challenge id.
  for (const meta of await listDetectionChallenges()) {
    try {
      engine.registerDetectionChallenge(await loadDetectionChallenge(meta.id));
    } catch (err) {
      console.warn('[tournament] Could not load detection challenge', meta.id, errorMessage(err));
    }
  }

  // Ensure tournament is active so submissions are processed
  engine.state = TOURNAMENT_STATES.ACTIVE;
  if (!engine.startTime) {
    engine.startTime = Date.now() - 3600000; // 1 hour ago
  }

  // Restore state from disk if exists
  const stateFile = getTournamentStateFile();
  try {
    if (fsSync.existsSync(stateFile)) {
      const raw = await fs.readFile(stateFile, 'utf8');
      const saved = JSON.parse(raw);
      if (saved && Array.isArray(saved.teams)) {
        for (const t of saved.teams) {
          // R29: legacy state files may carry plaintext team tokens;
          // strip the token before the team record enters the engine.
          const safeTeam = { ...(t || {}) };
          delete safeTeam.token;
          if (safeTeam.id) engine.teams.set(safeTeam.id, safeTeam);
        }
      }
      if (saved && Array.isArray(saved.solves)) {
        engine.solves = saved.solves;
      }
      if (saved && Array.isArray(saved.announcements)) {
        engine.announcements = saved.announcements;
      }
      if (saved && Array.isArray(saved.alerts)) {
        engine.alerts = saved.alerts;
      }
      if (saved && saved.challenges) {
        for (const sc of saved.challenges) {
          const c = engine.challenges.get(sc.id);
          if (c) {
            // Never restore flag material from a legacy state file.
            c.solvesCount = sc.solvesCount || 0;
            c.currentPoints = sc.currentPoints || c.currentPoints;
            c.firstBlood = sc.firstBlood || null;
            c.solves = sc.solves || [];
          }
        }
      }
    }
  } catch (err: unknown) {
    console.warn('[tournament] Could not restore saved state:', errorMessage(err));
  }

  cachedEngine = engine;
  return engine;
}

export async function persistTournamentState(engine: TournamentEngine): Promise<boolean> {
  try {
    // R29: single shared writer — atomic tmp+rename, 0600 — persisting
    // exportState() (which strips team tokens and challenge/AD flags).
    await writeTournamentStateFile(engine.exportState());
    return true;
  } catch (err: unknown) {
    console.warn('[tournament] Could not persist state:', errorMessage(err));
    return false;
  }
}
