import fs from 'node:fs/promises';
import path from 'node:path';
import { TournamentEngine, TOURNAMENT_STATES } from './tournament.js';
import { CHALLENGE_TEMPLATES } from './kctf.js';
import { buildAiCtfChallengeCatalog } from './redairange.js';
import { listHunts, loadHuntManifest } from './hunt.js';
import { listDetectionChallenges, loadDetectionChallenge } from './detection.js';
import { getVigilanteConfigDir } from './config.js';

/**
 * Read-only view of the persisted tournament state.
 *
 * The web portal (apps/web/src/lib/ctf-tournament-server.ts) is the only
 * writer: it must persist exportState() via writeTournamentStateFile()
 * below (atomic, 0600 — standings/state are not world-readable) to
 * <configDir>/ctf-tournament.json on
 * a successful flag submission (and on RedAiRange bridge creation). The
 * TUI, MCP server, and CLI are readers — they rebuild a live
 * TournamentEngine from that file so participants see real standings
 * instead of hardcoded demo data.
 *
 * The loader below never writes, never mutates the file, and never fabricates
 * teams, solves, or scores: when no state has been persisted yet (or the
 * file is unreadable / not a tournament state), it returns null and the
 * caller says so honestly.
 *
 * Unlike the web layer's own restore, this reader also restores adState
 * and kothState when present in the file (exportState() includes them),
 * so the live AD tick and the KoTH king survive the round-trip. Proof
 * tokens are never in the file — hillProofTokens live outside
 * exportState() by design — so a restored engine can display the king
 * but can never claim a hill.
 */

export function getTournamentStateFile() {
  return path.join(getVigilanteConfigDir(), 'ctf-tournament.json');
}

function seedChallenges(engine) {
  const allTemplates = [...CHALLENGE_TEMPLATES, ...buildAiCtfChallengeCatalog()];
  for (const chal of allTemplates) {
    try {
      engine.addChallenge({
        id: chal.id,
        name: chal.name,
        category: chal.category,
        difficulty: chal.difficulty,
        port: chal.port,
        protocol: chal.protocol,
        // Never seed from a template flag (R13): dynamic per-team flags
        // are the expected value; addChallenge generates a random
        // non-accepted default when none is supplied.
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
}

async function seedHunts(engine) {
  // Same registration the web layer performs at engine creation
  // (ctf-tournament-server.ts): every finding becomes a tournament
  // challenge, so the restored solve matrix includes hunt columns and
  // saved hunt solve counts restore by id. One broken hunt must not
  // hide the rest — listHunts already skips corrupt manifests, and a
  // manifest that cannot load is skipped here.
  let metas;
  try {
    metas = await listHunts();
  } catch {
    return;
  }
  for (const meta of metas) {
    try {
      engine.registerHunt(await loadHuntManifest(meta.id));
    } catch {
      // Skip a hunt whose manifest cannot load; templates still seed.
    }
  }
}

async function seedDetections(engine) {
  let metas;
  try {
    metas = await listDetectionChallenges();
  } catch {
    return;
  }
  for (const meta of metas) {
    try {
      engine.registerDetectionChallenge(await loadDetectionChallenge(meta.id));
    } catch {
      // Skip a detection challenge whose definition cannot load.
    }
  }
}

export async function loadTournamentEngineFromDisk() {
  let raw;
  try {
    raw = await fs.readFile(getTournamentStateFile(), 'utf8');
  } catch {
    return null;
  }

  let saved;
  try {
    saved = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!saved || typeof saved !== 'object' || !Array.isArray(saved.teams)) {
    return null;
  }

  const engine = new TournamentEngine({
    id: typeof saved.id === 'string' ? saved.id : 'vigilante-kctf-arena',
    title: typeof saved.title === 'string' ? saved.title : 'Vigilante kCTF Cyber Range Tournament'
  });
  seedChallenges(engine);
  await seedHunts(engine);
  await seedDetections(engine);

  if (Object.values(TOURNAMENT_STATES).includes(saved.state)) {
    engine.state = saved.state;
  }
  if (saved.startTime) engine.startTime = saved.startTime;
  if (saved.freezeTime) engine.freezeTime = saved.freezeTime;
  if (saved.endTime) engine.endTime = saved.endTime;

  for (const t of saved.teams) {
    if (t && typeof t.id === 'string') {
      // Legacy state files may carry team tokens: never restore them
      // into a live engine (exportState strips them on the way out).
      const { token, ...rest } = t;
      engine.teams.set(t.id, rest);
    }
  }
  if (Array.isArray(saved.solves)) engine.solves = saved.solves;
  if (Array.isArray(saved.announcements)) engine.announcements = saved.announcements;
  if (Array.isArray(saved.alerts)) engine.alerts = saved.alerts;
  if (saved.challenges) {
    for (const sc of saved.challenges) {
      const c = engine.challenges.get(sc.id);
      if (c) {
        c.solvesCount = sc.solvesCount || 0;
        c.currentPoints = sc.currentPoints || c.currentPoints;
        c.firstBlood = sc.firstBlood || null;
        c.solves = sc.solves || [];
      }
    }
  }
  if (saved.adState && typeof saved.adState === 'object') {
    engine.adState = {
      ...saved.adState,
      services: Array.isArray(saved.adState.services)
        ? saved.adState.services.map((s) => {
            const { defaultFlag, flag, token, ...rest } = s || {};
            return rest;
          })
        : []
    };
  }
  if (saved.kothState && typeof saved.kothState === 'object') {
    engine.kothState = saved.kothState;
  }

  return engine;
}

/**
 * Persist tournament state atomically with 0600 permissions (R29).
 * exportState() already strips team tokens and challenge/service flags;
 * the file itself must still not be world-readable. The web writer
 * (apps/web/src/lib/ctf-tournament-server.ts) should call this instead
 * of writing ctf-tournament.json directly. Tmp+rename so readers never
 * see a partial file; chmod before rename so a pre-existing tmp file
 * with looser permissions cannot carry into place.
 */
export async function writeTournamentStateFile(state) {
  const file = getTournamentStateFile();
  await fs.mkdir(path.dirname(file), { recursive: true });
  const tmpFile = `${file}.tmp`;
  await fs.writeFile(tmpFile, JSON.stringify(state, null, 2), { mode: 0o600 });
  await fs.chmod(tmpFile, 0o600);
  await fs.rename(tmpFile, file);
  return file;
}
