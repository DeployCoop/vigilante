import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { logger } from '../utils/logger.js';
import { getVigilanteConfigDir, resolveCtfFlagSecret, requireCtfFlagSecret } from './config.js';
import { HUNT_FINDING_POINTS, huntFindingChallengeId, huntResponseChallengeId, validateHuntManifest } from './hunt.js';
import {
  DETECTION_POINTS,
  DetectionRuleError,
  detectionChallengeId,
  gradeDetectionRule,
  validateDetectionChallenge
} from './detection.js';

export const TOURNAMENT_MODES = {
  JEOPARDY: 'jeopardy',
  ATTACK_DEFENSE: 'attack-defense',
  KOTH: 'koth'
};

export const TOURNAMENT_STATES = {
  DRAFT: 'DRAFT',
  REGISTRATION: 'REGISTRATION',
  COUNTDOWN: 'COUNTDOWN',
  ACTIVE: 'ACTIVE',
  FROZEN: 'FROZEN',
  PAUSED: 'PAUSED',
  ENDED: 'ENDED',
  ARCHIVED: 'ARCHIVED'
};

export const FIRST_BLOOD_BONUSES = [
  { rank: 1, multiplier: 0.10, label: 'First Blood (1st)', badge: '🩸' },
  { rank: 2, multiplier: 0.05, label: 'Second Blood (2nd)', badge: '🥈' },
  { rank: 3, multiplier: 0.02, label: 'Third Blood (3rd)', badge: '🥉' }
];

// M-histories: submissions/solves grew without bound for the life of a
// tournament, and submitFlag's rate-limit check filtered the entire
// submissions array per submit (O(n) per submit). Histories are
// capped to the most recent entries; rate limiting uses a per-pair
// timestamp window (see recentSubmissions) instead of the full array.
// The AD tick-history cap lives in ad-runner.js, the single AD scorer.
export const MAX_SUBMISSIONS = 5000;
export const MAX_SOLVES = 5000;
export const SUBMISSION_RATE_LIMIT = 5;
export const SUBMISSION_RATE_WINDOW_MS = 60000;

// Team registration bounds (registerTeam). Names/members are rendered
// on scoreboards and persisted; keep them short and control-char free.
export const TEAM_NAME_MAX_LENGTH = 64;
export const TEAM_EMAIL_MAX_LENGTH = 254;
export const TEAM_MEMBERS_MAX = 20;
export const TEAM_MEMBER_NAME_MAX_LENGTH = 64;

/**
 * Calculates dynamic decay points for a Jeopardy challenge based on total solves
 */
export function calculateDynamicPoints({
  initialPoints = 500,
  minimumPoints = 100,
  decaySolves = 30,
  solveCount = 0
} = {}) {
  if (solveCount <= 1) return initialPoints;
  if (solveCount >= decaySolves) return minimumPoints;

  const pointRange = minimumPoints - initialPoints;
  const decaySquare = decaySolves * decaySolves;
  const currentSolvesSquare = (solveCount - 1) * (solveCount - 1);
  const calculated = Math.floor((pointRange / decaySquare) * currentSolvesSquare + initialPoints);

  return Math.max(minimumPoints, calculated);
}

/**
 * Generates an HMAC-derived per-team dynamic flag to prevent flag sharing
 */
export function generateTeamDynamicFlag({
  teamId,
  challengeId,
  secretKey
}) {
  const hmac = crypto.createHmac('sha256', requireCtfFlagSecret(secretKey));
  hmac.update(`${teamId}:${challengeId}`);
  const digest = hmac.digest('hex').slice(0, 16);
  return `VIGILANTE{${challengeId}_${teamId}_${digest}}`;
}

/**
 * Generate a fresh random flag for a challenge added without an explicit
 * one. The old fallback was derivable from the challenge id alone, so a
 * non-dynamic challenge with no explicit flag was solvable by anyone who
 * knew the id. A generated flag is still shared/static on the
 * non-dynamic path — prefer dynamic per-team flags — but it is not
 * guessable, and exportState() strips it before persistence.
 */
export function generateChallengeFlag(challengeId) {
  const cleanId = String(challengeId || 'challenge').replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
  return `VIGILANTE{${cleanId}_${crypto.randomBytes(16).toString('hex')}}`;
}

/**
 * Constant-time flag comparison. A plain `===` leaks the correct flag
 * length and prefix through timing; submitted flags are secrets, so they
 * are compared the same way hill proof tokens already are (claimHill):
 * equal-length buffers through crypto.timingSafeEqual, false otherwise.
 */
export function flagsEqual(submitted, expected) {
  const provided = Buffer.from(String(submitted || ''), 'utf8');
  const wanted = Buffer.from(String(expected || ''), 'utf8');
  return provided.length === wanted.length && wanted.length > 0 &&
    crypto.timingSafeEqual(provided, wanted);
}

/**
 * Normalize a hunt finding answer for comparison: surrounding whitespace
 * and letter case carry no meaning for the short canonical answers hunts
 * use (IPs, hostnames, usernames, tool names), so both are stripped. The
 * canonical answer is stored unnormalized; normalization happens at
 * compare time on both sides.
 */
export function normalizeHuntAnswer(answer) {
  return String(answer ?? '').trim().toLowerCase();
}

/**
 * Derive the per-team HMAC flag for one hunt finding answer. Same pattern
 * as generateTeamDynamicFlag, but the HMAC input also carries the hunt,
 * the finding, and the (normalized) answer — so the derived flag is equal
 * to the expected flag iff the submitted answer matches the canonical
 * answer after normalization. The flag itself is never shown to a
 * participant; it is an internal comparison token.
 */
export function generateHuntAnswerFlag({
  teamId,
  huntId,
  findingId,
  answer,
  secretKey
}) {
  const hmac = crypto.createHmac('sha256', requireCtfFlagSecret(secretKey));
  hmac.update(`${teamId}:${huntId}:${findingId}:${normalizeHuntAnswer(answer)}`);
  const digest = hmac.digest('hex').slice(0, 16);
  return `VIGILANTE{hunt-${huntId}-${findingId}_${teamId}_${digest}}`;
}

/**
 * Core Tournament Engine class managing Jeopardy, Attack-Defense, and King of the Hill
 */
export class TournamentEngine {
  /**
   * @param {Object} [options]
   * @param {string} [options.id='vigilante-cup-2026']
   * @param {string} [options.title='Vigilante Cyber Defense CTF Tournament']
   * @param {string[]} [options.modes] - Tournament modes (TOURNAMENT_MODES values)
   * @param {string} [options.activeMode]
   * @param {number} [options.initialPoints=500]
   * @param {number} [options.minimumPoints=100]
   * @param {number} [options.decaySolves=30]
   * @param {string} [options.secretKey] - CTF flag HMAC secret; falls back to
   *   resolveCtfFlagSecret() and then an ephemeral per-engine key
   */
  constructor({
    id = 'vigilante-cup-2026',
    title = 'Vigilante Cyber Defense CTF Tournament',
    modes = [TOURNAMENT_MODES.JEOPARDY, TOURNAMENT_MODES.ATTACK_DEFENSE, TOURNAMENT_MODES.KOTH],
    activeMode = TOURNAMENT_MODES.JEOPARDY,
    initialPoints = 500,
    minimumPoints = 100,
    decaySolves = 30,
    secretKey
  } = {}) {
    this.id = id;
    this.title = title;
    this.modes = modes;
    this.activeMode = activeMode;
    this.state = TOURNAMENT_STATES.DRAFT;
    this.initialPoints = initialPoints;
    this.minimumPoints = minimumPoints;
    this.decaySolves = decaySolves;
    // Prefer the operator-configured CTF secret so flags agree with the
    // sandbox spawner and the CLI/MCP verification paths; fall back to an
    // ephemeral per-engine key for standalone in-process games.
    this.secretKey = resolveCtfFlagSecret(secretKey) || crypto.randomBytes(32).toString('hex');

    // Timestamps
    this.createdAt = new Date().toISOString();
    this.startTime = null;
    this.freezeTime = null;
    this.endTime = null;

    // State collections
    this.teams = new Map();
    this.challenges = new Map();
    // Hunt manifests (with canonical answers) live OUTSIDE exportState()
    // for the same reason hillProofTokens do: anyone who can dump state
    // must not thereby gain the answers. registerHunt() is the only
    // writer; the web server loads manifests from disk at startup.
    this.huntManifests = new Map();
    // Detection definitions (with held-out events) follow the same rule:
    // registerDetectionChallenge() is the only writer, and exportState()
    // never includes this map or any submitted rule.
    this.detectionChallenges = new Map();
    this.solves = [];
    this.submissions = [];
    this.announcements = [];
    this.alerts = [];
    // Per team:challenge recent-submission timestamps (last 60s) for the
    // rate-limit check, so it no longer scans the whole submissions array.
    this.recentSubmissions = new Map();

    // Attack-Defense state
    this.adState = {
      currentTick: 0,
      tickDurationSeconds: 120,
      services: [], // [{ id, name, port, defaultFlag }]
      tickHistory: []
    };

    // King of the Hill state
    this.kothState = {
      hills: [
        {
          id: 'citadel-01',
          name: 'The Citadel Core Hill',
          port: 32001,
          category: 'pwn',
          currentKing: null,
          kingSinceTick: null,
          totalReignTicks: {},
          pointsPerTick: 25,
          dethroneBonus: 50
        }
      ],
      currentTick: 0,
      tickDurationSeconds: 30,
      history: []
    };

    // KotH proof tokens live OUTSIDE kothState so exportState() can never
    // leak them. A token is the hill's current proof of control: the
    // organizer reads it via getHillProofToken (it models the token served
    // by the hill itself), a claimant must present it, and it rotates on
    // every successful claim.
    this.hillProofTokens = new Map(
      this.kothState.hills.map(h => [h.id, crypto.randomBytes(16).toString('hex')])
    );

    // Live Event Bus listeners
    this.eventListeners = [];
  }

  /**
   * Subscribe to tournament events (SOLVE, FIRST_BLOOD, KOTH, TICK, HINT, etc.)
   */
  onEvent(callback) {
    if (typeof callback === 'function') {
      this.eventListeners.push(callback);
    }
  }

  /**
   * Broadcast an event to all subscribers
   */
  broadcastEvent(eventType, payload) {
    const event = {
      type: eventType,
      timestamp: new Date().toISOString(),
      ...payload
    };
    for (const listener of this.eventListeners) {
      try {
        listener(event);
      } catch (err) {
        logger.error('TOURNAMENT:EVENT', `Error in event listener: ${err.message}`);
      }
    }
  }

  /**
   * Register a new team with unique API token and dynamic credentials.
   * The token is returned to the caller exactly once (here); it is
   * never persisted — exportState() strips it and the state loaders
   * strip legacy copies — so a restarted portal cannot re-issue it.
   * Validation is bounded and fail-closed: this is the operator
   * registration path (web POST /api/ctf/teams, CLI ctf teams), and
   * name/members land on scoreboards and in persisted state.
   * Errors carry a `code`: TEAM_INVALID (400) or TEAM_EXISTS (409).
   * @param {{ name: string, email?: string|null, members?: string[] }} input
   * @returns {Object} the new team record, including its one-time token
   */
  registerTeam({ name, email = null, members = [] } = {}) {
    const invalid = (message) => {
      const err = new Error(message);
      err.code = 'TEAM_INVALID';
      return err;
    };
    if (!name || typeof name !== 'string') {
      throw invalid('Valid team name is required');
    }
    const cleanName = name.trim();
    if (!cleanName) {
      throw invalid('Valid team name is required');
    }
    if (cleanName.length > TEAM_NAME_MAX_LENGTH) {
      throw invalid(`Team name must be at most ${TEAM_NAME_MAX_LENGTH} characters`);
    }
    if (/[\u0000-\u001f\u007f]/.test(cleanName)) {
      throw invalid('Team name must not contain control characters');
    }
    let cleanEmail = null;
    if (email !== null && email !== undefined && email !== '') {
      if (typeof email !== 'string' || email.trim().length > TEAM_EMAIL_MAX_LENGTH ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        throw invalid('Team email must be a valid email address');
      }
      cleanEmail = email.trim();
    }
    if (!Array.isArray(members)) {
      throw invalid('Team members must be an array of names');
    }
    if (members.length > TEAM_MEMBERS_MAX) {
      throw invalid(`Team may have at most ${TEAM_MEMBERS_MAX} members`);
    }
    const cleanMembers = members.map((member) => {
      if (typeof member !== 'string' || !member.trim() ||
          member.trim().length > TEAM_MEMBER_NAME_MAX_LENGTH ||
          /[\u0000-\u001f\u007f]/.test(member)) {
        throw invalid(`Each team member must be a name of at most ${TEAM_MEMBER_NAME_MAX_LENGTH} characters`);
      }
      return member.trim();
    });

    for (const team of this.teams.values()) {
      if (team.name.toLowerCase() === cleanName.toLowerCase()) {
        const err = new Error(`Team '${cleanName}' is already registered`);
        err.code = 'TEAM_EXISTS';
        throw err;
      }
    }

    const teamId = 'team_' + crypto.randomBytes(4).toString('hex');
    const teamToken = 'tk_' + crypto.randomBytes(16).toString('hex');

    const newTeam = {
      id: teamId,
      name: cleanName,
      email: cleanEmail,
      members: cleanMembers,
      token: teamToken,
      score: 0,
      jeopardyScore: 0,
      adAttackScore: 0,
      adDefenseScore: 0,
      adSlaScore: 0,
      kothScore: 0,
      lastSolveTimestamp: 0,
      solves: [], // challenge IDs
      submissionsCount: 0,
      instanceCount: 0,
      registeredAt: new Date().toISOString()
    };

    this.teams.set(teamId, newTeam);
    return newTeam;
  }

  /**
   * Get team by ID or token
   */
  getTeam(identifier) {
    if (this.teams.has(identifier)) return this.teams.get(identifier);
    for (const team of this.teams.values()) {
      if (team.token === identifier) return team;
    }
    return null;
  }

  /**
   * Add a challenge to the tournament catalog. Per-challenge point
   * overrides let hunt findings price differently from live challenges
   * (flat 100 each); when omitted, the engine-wide defaults apply.
   */
  addChallenge({
    id,
    name,
    category = 'web',
    difficulty = 'Easy',
    port = 8080,
    protocol = 'TCP',
    defaultFlag = null,
    isDynamicFlag = true,
    description = '',
    hints = [],
    wave = 1,
    kind = 'challenge',
    huntId = null,
    findingId = null,
    actionId = null,
    detectionId = null,
    initialPoints = this.initialPoints,
    minimumPoints = this.minimumPoints,
    decaySolves = this.decaySolves
  }) {
    if (!id || !name) {
      throw new Error('Challenge id and name required');
    }

    const challenge = {
      id,
      name,
      category,
      difficulty,
      port,
      protocol,
      defaultFlag: defaultFlag || generateChallengeFlag(id),
      isDynamicFlag,
      description,
      hints,
      wave,
      released: wave === 1,
      kind,
      huntId,
      findingId,
      actionId,
      detectionId,
      initialPoints,
      minimumPoints,
      decaySolves,
      solvesCount: 0,
      currentPoints: initialPoints,
      firstBlood: null,
      solves: []
    };

    this.challenges.set(id, challenge);
    return challenge;
  }

  /**
   * Register one hunt: every finding becomes a tournament challenge of
   * kind 'hunt' worth HUNT_FINDING_POINTS (flat, no decay — see hunt.js).
   * The validated manifest (with canonical answers) is stored in
   * huntManifests, which exportState() never includes. Re-registering
   * preserves live solve state: only the finding metadata is refreshed.
   */
  registerHunt(manifest) {
    const valid = validateHuntManifest(manifest);
    // Deep-clone so a caller mutating their manifest object afterwards
    // cannot change the engine's canonical answers.
    this.huntManifests.set(valid.id, JSON.parse(JSON.stringify(valid)));
    const registered = [];
    for (const finding of valid.findings) {
      const challengeId = huntFindingChallengeId(valid.id, finding.id);
      const existing = this.challenges.get(challengeId);
      if (existing) {
        existing.name = finding.title;
        existing.description = finding.question;
        existing.difficulty = valid.difficulty;
        registered.push(challengeId);
        continue;
      }
      this.addChallenge({
        id: challengeId,
        name: finding.title,
        category: 'hunt',
        difficulty: valid.difficulty,
        description: finding.question,
        hints: [],
        wave: 1,
        kind: 'hunt',
        huntId: valid.id,
        findingId: finding.id,
        initialPoints: HUNT_FINDING_POINTS,
        minimumPoints: HUNT_FINDING_POINTS,
        decaySolves: 1
      });
      registered.push(challengeId);
    }
    for (const action of valid.response?.actions || []) {
      const challengeId = huntResponseChallengeId(valid.id, action.id);
      const existing = this.challenges.get(challengeId);
      if (existing) {
        existing.name = action.title;
        existing.difficulty = valid.difficulty;
        registered.push(challengeId);
        continue;
      }
      this.addChallenge({
        id: challengeId,
        name: action.title,
        category: 'hunt',
        difficulty: valid.difficulty,
        description: `Response action (${action.kind}) for hunt '${valid.id}'`,
        hints: [],
        wave: 1,
        kind: 'hunt-response',
        huntId: valid.id,
        actionId: action.id,
        initialPoints: action.points,
        minimumPoints: action.points,
        decaySolves: 1
      });
      registered.push(challengeId);
    }
    return registered;
  }

  /**
   * Register one detection-rule challenge. The validated definition
   * (including held-out events) is stored outside exportState(); the
   * tournament challenge itself carries only the detection id and flat
   * DETECTION_POINTS pricing. Re-registering refreshes public metadata
   * while preserving live solve state.
   */
  registerDetectionChallenge(definition) {
    const valid = validateDetectionChallenge(definition);
    this.detectionChallenges.set(valid.id, JSON.parse(JSON.stringify(valid)));
    const challengeId = detectionChallengeId(valid.id);
    const existing = this.challenges.get(challengeId);
    if (existing) {
      existing.name = valid.title;
      existing.description = valid.description;
      existing.difficulty = valid.difficulty;
      existing.kind = 'detection';
      existing.detectionId = valid.id;
      return challengeId;
    }
    this.addChallenge({
      id: challengeId,
      name: valid.title,
      category: 'detection',
      difficulty: valid.difficulty,
      description: valid.description,
      hints: [],
      wave: 1,
      kind: 'detection',
      detectionId: valid.id,
      initialPoints: DETECTION_POINTS,
      minimumPoints: DETECTION_POINTS,
      decaySolves: 1
    });
    return challengeId;
  }

  /**
   * Start the tournament
   */
  start({ durationHours = 4, freezeHoursBeforeEnd = 1 } = {}) {
    const now = Date.now();
    this.startTime = now;
    this.endTime = now + durationHours * 3600 * 1000;
    this.freezeTime = this.endTime - freezeHoursBeforeEnd * 3600 * 1000;
    this.state = TOURNAMENT_STATES.ACTIVE;

    this.addAnnouncement({
      title: 'Tournament Started!',
      content: `The tournament is now LIVE! Duration: ${durationHours}h. Good luck competitors.`
    });
  }

  /**
   * Pause the tournament
   */
  pause(reason = 'Administrative Hold') {
    this.state = TOURNAMENT_STATES.PAUSED;
    this.addAnnouncement({
      title: 'Tournament Paused',
      content: `Tournament is temporarily paused: ${reason}`
    });
  }

  /**
   * Resume tournament
   */
  resume() {
    this.state = TOURNAMENT_STATES.ACTIVE;
    this.addAnnouncement({
      title: 'Tournament Resumed',
      content: 'The tournament has resumed. Continue hacking!'
    });
  }

  /**
   * Add announcement
   */
  addAnnouncement({ title, content }) {
    const announcement = {
      id: 'ann_' + Date.now(),
      title,
      content,
      timestamp: new Date().toISOString()
    };
    this.announcements.unshift(announcement);
    return announcement;
  }

  /**
   * Validate and submit a flag from a team
   */
  submitFlag({ teamId, challengeId, flag }) {
    if (this.state !== TOURNAMENT_STATES.ACTIVE && this.state !== TOURNAMENT_STATES.FROZEN) {
      return { success: false, reason: `Tournament is not active (Status: ${this.state})` };
    }

    const team = this.teams.get(teamId);
    if (!team) return { success: false, reason: 'Invalid team identifier' };

    const challenge = this.challenges.get(challengeId);
    if (!challenge) return { success: false, reason: 'Challenge not found' };

    // Hunt findings accept answers, not flags — submitting a flag here
    // would compare it against a derived flag nobody was ever shown.
    if (challenge.kind === 'hunt') {
      return { success: false, reason: 'Hunt findings accept answers, not flags — submit an answer instead' };
    }
    if (challenge.kind === 'detection') {
      return { success: false, reason: 'Detection challenges accept Sigma rules, not flags — submit a rule instead' };
    }
    if (challenge.kind === 'hunt-response') {
      return { success: false, reason: 'Hunt response actions are verified from state, not flags — effect the action and submit it for verification' };
    }

    const now = Date.now();
    const cleanFlag = (flag || '').trim();

    // Check duplicate solve
    if (team.solves.includes(challengeId)) {
      return { success: false, reason: 'Challenge already solved by your team' };
    }

    // Rate limiting: max 5 submissions per minute per team:challenge.
    // Uses the per-pair timestamp window instead of filtering the whole
    // submissions array on every submit (O(n) per submit).
    const rateKey = `${teamId}:${challengeId}`;
    const recentWindow = (this.recentSubmissions.get(rateKey) || [])
      .filter(t => now - t < SUBMISSION_RATE_WINDOW_MS);
    if (recentWindow.length >= SUBMISSION_RATE_LIMIT) {
      return { success: false, reason: 'Rate limit exceeded: Please wait before submitting again' };
    }
    recentWindow.push(now);
    this.recentSubmissions.set(rateKey, recentWindow);

    team.submissionsCount += 1;

    // Check if team submitted ANOTHER team's dynamic flag (Collusion detection)
    if (challenge.isDynamicFlag) {
      for (const [otherTeamId, otherTeam] of this.teams.entries()) {
        if (otherTeamId === teamId) continue;
        const otherFlag = generateTeamDynamicFlag({
          teamId: otherTeamId,
          challengeId,
          secretKey: this.secretKey
        });
        if (flagsEqual(cleanFlag, otherFlag)) {
          const alert = {
            id: 'alt_' + Date.now(),
            type: 'COLLUSION_DETECTED',
            severity: 'CRITICAL',
            message: `Flag sharing detected! Team '${team.name}' submitted dynamic flag belonging to Team '${otherTeam.name}' on challenge '${challenge.id}'!`,
            teams: [teamId, otherTeamId],
            challengeId,
            timestamp: new Date().toISOString()
          };
          this.alerts.unshift(alert);
          logger.error('TOURNAMENT:ANTI_CHEAT', alert.message);
          return {
            success: false,
            reason: 'Flag rejected: Security anomaly detected and logged for arbitration'
          };
        }
      }
    }

    // Expected flag check
    const expectedFlag = challenge.isDynamicFlag
      ? generateTeamDynamicFlag({ teamId, challengeId, secretKey: this.secretKey })
      : challenge.defaultFlag;

    // Only the expected flag counts. For dynamic-flag challenges the static
    // defaultFlag must NOT also be accepted: it is a shared value that
    // would bypass per-team flags.
    const isCorrect = flagsEqual(cleanFlag, expectedFlag);

    // The submission record keeps correctness only — never the submitted
    // flag value. Retaining plaintext flags (right or wrong) in memory
    // turns the submissions array into a flag store for anyone who can
    // dump engine state.
    const submissionRecord = {
      teamId,
      challengeId,
      isCorrect,
      timestamp: now
    };
    this.submissions.push(submissionRecord);
    if (this.submissions.length > MAX_SUBMISSIONS) {
      this.submissions.splice(0, this.submissions.length - MAX_SUBMISSIONS);
    }

    if (!isCorrect) {
      return { success: false, reason: 'Incorrect flag submitted' };
    }

    return this.recordCorrectSolve({ team, challenge, now });

  }

  /**
   * Shared scoring path for a verified correct solve (flag or hunt
   * answer): decay points from the challenge's own point curve, first
   * blood bonuses, solve records, and event broadcasts. One
   * implementation so Jeopardy and hunt solves can never drift apart.
   */
  recordCorrectSolve({ team, challenge, now }) {
    // Calculate score & decay
    challenge.solvesCount += 1;
    const basePoints = calculateDynamicPoints({
      initialPoints: challenge.initialPoints ?? this.initialPoints,
      minimumPoints: challenge.minimumPoints ?? this.minimumPoints,
      decaySolves: challenge.decaySolves ?? this.decaySolves,
      solveCount: challenge.solvesCount
    });

    challenge.currentPoints = basePoints;

    // First blood check
    let firstBloodBonus = 0;
    let bloodBadge = null;
    if (challenge.solvesCount === 1) {
      firstBloodBonus = Math.floor(basePoints * FIRST_BLOOD_BONUSES[0].multiplier);
      bloodBadge = FIRST_BLOOD_BONUSES[0].badge;
      challenge.firstBlood = team.name;
    } else if (challenge.solvesCount === 2) {
      firstBloodBonus = Math.floor(basePoints * FIRST_BLOOD_BONUSES[1].multiplier);
      bloodBadge = FIRST_BLOOD_BONUSES[1].badge;
    } else if (challenge.solvesCount === 3) {
      firstBloodBonus = Math.floor(basePoints * FIRST_BLOOD_BONUSES[2].multiplier);
      bloodBadge = FIRST_BLOOD_BONUSES[2].badge;
    }

    const earnedPoints = basePoints + firstBloodBonus;

    team.solves.push(challenge.id);
    team.jeopardyScore += earnedPoints;
    team.score += earnedPoints;
    team.lastSolveTimestamp = now;

    const solveEvent = {
      teamId: team.id,
      teamName: team.name,
      challengeId: challenge.id,
      challengeName: challenge.name,
      category: challenge.category,
      points: earnedPoints,
      basePoints,
      firstBloodBonus,
      bloodBadge,
      timestamp: now,
      isFrozen: this.state === TOURNAMENT_STATES.FROZEN
    };
    this.solves.push(solveEvent);
    if (this.solves.length > MAX_SOLVES) {
      this.solves.splice(0, this.solves.length - MAX_SOLVES);
    }
    challenge.solves.push(solveEvent);

    this.broadcastEvent('SOLVE_EVENT', solveEvent);
    if (firstBloodBonus > 0) {
      this.broadcastEvent('FIRST_BLOOD', {
        ...solveEvent,
        rank: challenge.solvesCount
      });
    }

    return {
      success: true,
      points: earnedPoints,
      basePoints,
      firstBloodBonus,
      bloodBadge,
      totalScore: team.score,
      solvesCount: challenge.solvesCount
    };
  }

  /**
   * Validate and submit a hunt finding answer from a team. Mirrors
   * submitFlag's gates (tournament state, duplicate solve, rate limit)
   * and its scoring (recordCorrectSolve), but the expected value is a
   * canonical answer from the hunt manifest, not a flag: both the
   * expected and the submitted answer are run through the per-team HMAC
   * derivation, and the derived flags are compared timing-safe — equal
   * iff the answers match after normalization.
   *
   * Collusion, hunt-shaped: hunt answers are short plaintext strings
   * (IPs, hostnames, usernames) shared by every team that solves the
   * finding, so answer-sharing is not detectable and not the abuse to
   * catch. What IS abuse is submitting another team's derived HMAC flag
   * as the "answer" — harvested flag material smuggled through the
   * answer channel. A legitimate answer can never equal a
   * VIGILANTE{...} flag, so a match against any other team's expected
   * flag is proof of exactly that, and is logged the same way
   * submitFlag logs flag sharing.
   */
  submitHuntAnswer({ teamId, huntId, findingId, answer }) {
    if (this.state !== TOURNAMENT_STATES.ACTIVE && this.state !== TOURNAMENT_STATES.FROZEN) {
      return { success: false, reason: `Tournament is not active (Status: ${this.state})` };
    }

    const team = this.teams.get(teamId);
    if (!team) return { success: false, reason: 'Invalid team identifier' };

    const challengeId = huntFindingChallengeId(huntId, findingId);
    const challenge = this.challenges.get(challengeId);
    if (!challenge || challenge.kind !== 'hunt' || challenge.huntId !== huntId || challenge.findingId !== findingId) {
      return { success: false, reason: 'Hunt finding not found' };
    }

    // The manifest must be loaded for the answer to be verifiable. A
    // registered finding without its manifest is a broken hunt, not a
    // free solve: fail closed.
    const manifest = this.huntManifests.get(huntId);
    const finding = manifest?.findings.find(f => f.id === findingId);
    if (!finding) {
      return { success: false, reason: `Hunt '${huntId}' is not loaded: answers cannot be verified` };
    }

    const now = Date.now();
    const cleanAnswer = String(answer ?? '').trim();
    if (!cleanAnswer) {
      return { success: false, reason: 'An answer is required' };
    }

    // Check duplicate solve
    if (team.solves.includes(challengeId)) {
      return { success: false, reason: 'Challenge already solved by your team' };
    }

    // Rate limiting: max 5 submissions per minute per team:challenge,
    // same window as submitFlag.
    const rateKey = `${teamId}:${challengeId}`;
    const recentWindow = (this.recentSubmissions.get(rateKey) || [])
      .filter(t => now - t < SUBMISSION_RATE_WINDOW_MS);
    if (recentWindow.length >= SUBMISSION_RATE_LIMIT) {
      return { success: false, reason: 'Rate limit exceeded: Please wait before submitting again' };
    }
    recentWindow.push(now);
    this.recentSubmissions.set(rateKey, recentWindow);

    team.submissionsCount += 1;

    // Collusion-shaped check: the submitted answer must never be another
    // team's derived flag for this finding. Flags are compared raw (not
    // normalized) — they are case-sensitive secrets.
    for (const [otherTeamId, otherTeam] of this.teams.entries()) {
      if (otherTeamId === teamId) continue;
      const otherFlag = generateHuntAnswerFlag({
        teamId: otherTeamId,
        huntId,
        findingId,
        answer: finding.answer,
        secretKey: this.secretKey
      });
      if (flagsEqual(cleanAnswer, otherFlag)) {
        const alert = {
          id: 'alt_' + Date.now(),
          type: 'COLLUSION_DETECTED',
          severity: 'CRITICAL',
          message: `Flag sharing detected! Team '${team.name}' submitted a derived hunt flag belonging to Team '${otherTeam.name}' on hunt finding '${challenge.id}'!`,
          teams: [teamId, otherTeamId],
          challengeId,
          timestamp: new Date().toISOString()
        };
        this.alerts.unshift(alert);
        logger.error('TOURNAMENT:ANTI_CHEAT', alert.message);
        return {
          success: false,
          reason: 'Flag rejected: Security anomaly detected and logged for arbitration'
        };
      }
    }

    // Expected vs submitted, both derived through the per-team HMAC so
    // the comparison is timing-safe and the canonical answer is never
    // compared as a bare string.
    const expectedFlag = generateHuntAnswerFlag({
      teamId,
      huntId,
      findingId,
      answer: finding.answer,
      secretKey: this.secretKey
    });
    const submittedFlag = generateHuntAnswerFlag({
      teamId,
      huntId,
      findingId,
      answer: cleanAnswer,
      secretKey: this.secretKey
    });
    const isCorrect = flagsEqual(submittedFlag, expectedFlag);

    // The submission record keeps correctness only — never the submitted
    // answer. Retaining answers (right or wrong) would turn the
    // submissions array into an answer store for anyone who can dump
    // engine state.
    const submissionRecord = {
      teamId,
      challengeId,
      isCorrect,
      timestamp: now
    };
    this.submissions.push(submissionRecord);
    if (this.submissions.length > MAX_SUBMISSIONS) {
      this.submissions.splice(0, this.submissions.length - MAX_SUBMISSIONS);
    }

    if (!isCorrect) {
      return { success: false, reason: 'Incorrect answer submitted' };
    }

    return this.recordCorrectSolve({ team, challenge, now });
  }

  submitHuntResponse({ teamId, huntId, actionId, verification }) {
    if (this.state !== TOURNAMENT_STATES.ACTIVE && this.state !== TOURNAMENT_STATES.FROZEN) {
      return { success: false, reason: `Tournament is not active (Status: ${this.state})` };
    }
    const team = this.teams.get(teamId);
    if (!team) return { success: false, reason: 'Invalid team identifier' };
    const challengeId = huntResponseChallengeId(huntId, actionId);
    const challenge = this.challenges.get(challengeId);
    if (!challenge || challenge.kind !== 'hunt-response' ||
        challenge.huntId !== huntId || challenge.actionId !== actionId) {
      return { success: false, reason: 'Hunt response action not found' };
    }
    const manifest = this.huntManifests.get(huntId);
    if (!manifest?.response?.actions?.some(a => a.id === actionId)) {
      return { success: false, reason: `Hunt '${huntId}' is not loaded: response cannot be scored` };
    }
    if (!verification || !['VERIFIED', 'ATTESTED'].includes(verification.outcome)) {
      return { success: false, reason: `Response action not verified (${verification?.outcome || 'no verification'})` };
    }
    if (team.solves.includes(challengeId)) {
      return { success: false, reason: 'Challenge already solved by your team' };
    }
    const now = Date.now();
    const rateKey = `${teamId}:${challengeId}`;
    const recentWindow = (this.recentSubmissions.get(rateKey) || [])
      .filter(t => now - t < SUBMISSION_RATE_WINDOW_MS);
    if (recentWindow.length >= SUBMISSION_RATE_LIMIT) {
      return { success: false, reason: 'Rate limit exceeded: Please wait before submitting again' };
    }
    recentWindow.push(now);
    this.recentSubmissions.set(rateKey, recentWindow);
    team.submissionsCount += 1;
    // Record outcome+basis only — never the seeded target. ATTESTED
    // stays distinguishable from VERIFIED in the submission record.
    this.submissions.push({
      teamId, challengeId, isCorrect: true, timestamp: now,
      responseOutcome: verification.outcome, responseBasis: verification.basis
    });
    if (this.submissions.length > MAX_SUBMISSIONS) {
      this.submissions.splice(0, this.submissions.length - MAX_SUBMISSIONS);
    }
    return this.recordCorrectSolve({ team, challenge, now });
  }

  /**
   * Grade and submit a Sigma-subset detection rule. Mirrors the hunt/flag
   * gates and rate limit (5/min per team:challenge). Feedback is the
   * aggregate object from gradeDetectionRule() only: counts, precision,
   * recall, and thresholds. Held-out events and the submitted rule are
   * never recorded in submissions or exported state.
   */
  submitDetectionRule({ teamId, challengeId, rule }) {
    if (this.state !== TOURNAMENT_STATES.ACTIVE && this.state !== TOURNAMENT_STATES.FROZEN) {
      return { success: false, reason: `Tournament is not active (Status: ${this.state})` };
    }

    const team = this.teams.get(teamId);
    if (!team) return { success: false, reason: 'Invalid team identifier' };

    const challenge = this.challenges.get(challengeId);
    if (!challenge || challenge.kind !== 'detection' || !challenge.detectionId) {
      return { success: false, reason: 'Detection challenge not found' };
    }

    const definition = this.detectionChallenges.get(challenge.detectionId);
    if (!definition) {
      return {
        success: false,
        reason: `Detection challenge '${challenge.detectionId}' is not loaded: rules cannot be graded`
      };
    }

    if (typeof rule !== 'string' || !rule.trim()) {
      return { success: false, reason: 'A Sigma YAML rule is required', code: 'DETECTION_RULE_INVALID' };
    }
    if (team.solves.includes(challengeId)) {
      return { success: false, reason: 'Challenge already solved by your team' };
    }

    const now = Date.now();
    const rateKey = `${teamId}:${challengeId}`;
    const recentWindow = (this.recentSubmissions.get(rateKey) || [])
      .filter(t => now - t < SUBMISSION_RATE_WINDOW_MS);
    if (recentWindow.length >= SUBMISSION_RATE_LIMIT) {
      return { success: false, reason: 'Rate limit exceeded: Please wait before submitting again' };
    }
    recentWindow.push(now);
    this.recentSubmissions.set(rateKey, recentWindow);
    team.submissionsCount += 1;

    let feedback;
    try {
      feedback = gradeDetectionRule(rule, definition);
    } catch (err) {
      if (err instanceof DetectionRuleError || err?.code === 'DETECTION_RULE_INVALID') {
        this.submissions.push({ teamId, challengeId, isCorrect: false, timestamp: now });
        if (this.submissions.length > MAX_SUBMISSIONS) {
          this.submissions.splice(0, this.submissions.length - MAX_SUBMISSIONS);
        }
        return { success: false, reason: err.message, code: 'DETECTION_RULE_INVALID' };
      }
      throw err;
    }

    this.submissions.push({
      teamId,
      challengeId,
      isCorrect: feedback.solved,
      timestamp: now
    });
    if (this.submissions.length > MAX_SUBMISSIONS) {
      this.submissions.splice(0, this.submissions.length - MAX_SUBMISSIONS);
    }

    if (!feedback.solved) {
      return {
        success: false,
        reason: 'Detection rule did not meet the precision/recall thresholds',
        feedback
      };
    }

    return {
      ...this.recordCorrectSolve({ team, challenge, now }),
      feedback
    };
  }

  // Attack-Defense scoring lives in exactly one place:
  // AttackDefenseRunner (engine/ad-runner.js, AD_POINTS table). A second
  // scorer used to live here (runAttackDefenseTick: +10 defense/+5 SLA,
  // no attack, no penalties) writing the same adState/team scores as
  // the runner's +100/−50/−25/+150 table — had both ever run, standings
  // would double-count at two different rates. It had no production
  // caller (tests only) and was removed 2026-12-24; do not re-add a
  // tick here. adState on this engine is the shared record the runner
  // advances (currentTick, tickHistory).

  /**
   * Read a hill's current proof token (organizer / hill-service channel).
   * Deliberately not part of exportState(): anyone who can dump state must
   * not thereby gain the ability to claim hills.
   */
  getHillProofToken(hillId = 'citadel-01') {
    const hill = this.kothState.hills.find(h => h.id === hillId);
    if (!hill) throw new Error(`Hill '${hillId}' not found`);
    return this.hillProofTokens.get(hill.id);
  }

  /**
   * Claim Hill in King of the Hill (KotH) mode. The claimant must present
   * the hill's current proof token (see getHillProofToken); a missing or
   * wrong token changes nothing — no crown transfer, no dethrone bonus.
   * On a successful claim the token rotates and the new token is returned
   * to the new king (their planted proof for the next defense cycle).
   */
  claimHill({ hillId = 'citadel-01', teamId, proofToken }) {
    const hill = this.kothState.hills.find(h => h.id === hillId);
    if (!hill) throw new Error(`Hill '${hillId}' not found`);

    const team = this.teams.get(teamId);
    if (!team) throw new Error(`Team '${teamId}' not registered`);

    const prevKing = hill.currentKing;
    if (prevKing === teamId) {
      return { success: true, message: 'You already hold the crown!' };
    }

    const expectedToken = this.hillProofTokens.get(hill.id);
    const provided = Buffer.from(String(proofToken || ''), 'utf8');
    const expected = Buffer.from(String(expectedToken || ''), 'utf8');
    const proofValid = provided.length === expected.length && expected.length > 0 &&
      crypto.timingSafeEqual(provided, expected);
    if (!proofValid) {
      return {
        success: false,
        hillId,
        message: `Invalid or missing proof token for hill '${hillId}': the crown was not transferred.`
      };
    }

    let bonus = 0;
    if (prevKing !== null) {
      bonus = hill.dethroneBonus;
      team.kothScore += bonus;
      team.score += bonus;
    }

    hill.currentKing = teamId;
    hill.kingSinceTick = this.kothState.currentTick;

    // Rotate the proof: the token that just claimed the hill is spent.
    const newProofToken = crypto.randomBytes(16).toString('hex');
    this.hillProofTokens.set(hill.id, newProofToken);

    const claimEvent = {
      hillId,
      newKing: team.name,
      newKingId: teamId,
      previousKing: prevKing ? this.teams.get(prevKing)?.name : null,
      dethroneBonus: bonus,
      tick: this.kothState.currentTick,
      timestamp: new Date().toISOString()
    };

    this.kothState.history.unshift(claimEvent);
    this.broadcastEvent('KOTH_CROWN_CHANGE', claimEvent);
    this.addAnnouncement({
      title: `👑 New King of the Hill on ${hill.name}!`,
      content: `Team '${team.name}' has claimed the crown from ${claimEvent.previousKing || 'the void'}! (+${bonus} pts)`
    });

    return {
      success: true,
      hillId,
      king: team.name,
      dethroneBonus: bonus,
      newProofToken
    };
  }

  /**
   * Run one King of the Hill tick: awards points to reigning king
   */
  runKothTick() {
    this.kothState.currentTick += 1;
    const tick = this.kothState.currentTick;
    const awards = [];

    for (const hill of this.kothState.hills) {
      if (hill.currentKing) {
        const kingTeam = this.teams.get(hill.currentKing);
        if (kingTeam) {
          kingTeam.kothScore += hill.pointsPerTick;
          kingTeam.score += hill.pointsPerTick;
          hill.totalReignTicks[hill.currentKing] = (hill.totalReignTicks[hill.currentKing] || 0) + 1;

          awards.push({
            hillId: hill.id,
            hillName: hill.name,
            kingId: kingTeam.id,
            kingName: kingTeam.name,
            points: hill.pointsPerTick,
            totalReign: hill.totalReignTicks[hill.currentKing]
          });
        }
      }
    }

    return { tick, awards };
  }

  /**
   * Returns current sorted leaderboard with tie-breaking logic
   */
  getLeaderboard({ revealFrozen = false } = {}) {
    const list = Array.from(this.teams.values()).map(t => ({
      id: t.id,
      name: t.name,
      totalScore: t.score,
      jeopardyScore: t.jeopardyScore,
      adAttackScore: t.adAttackScore,
      adDefenseScore: t.adDefenseScore,
      adSlaScore: t.adSlaScore,
      kothScore: t.kothScore,
      solvesCount: t.solves.length,
      lastSolveTimestamp: t.lastSolveTimestamp
    }));

    // Tie-breaking: Higher score first, earlier lastSolveTimestamp wins ties
    list.sort((a, b) => {
      if (b.totalScore !== a.totalScore) return b.totalScore - a.totalScore;
      return a.lastSolveTimestamp - b.lastSolveTimestamp;
    });

    return list.map((t, idx) => ({ rank: idx + 1, ...t }));
  }

  /**
   * Unlock a progressive Socratic hint for a challenge and apply configured penalty
   */
  unlockHint({ teamId, challengeId, tier = 1 }) {
    const team = this.teams.get(teamId);
    if (!team) throw new Error('Invalid team identifier');

    const challenge = this.challenges.get(challengeId);
    if (!challenge) throw new Error('Challenge not found');

    team.unlockedHints = team.unlockedHints || [];
    const existing = team.unlockedHints.find(h => h.challengeId === challengeId && h.tier === tier);
    if (existing) {
      return { success: true, alreadyUnlocked: true, ...existing };
    }

    // Penalty percentages: Tier 1 = 0%, Tier 2 = 10%, Tier 3 = 25%
    const penaltyRate = tier === 3 ? 0.25 : tier === 2 ? 0.10 : 0.00;
    const basePoints = challenge.currentPoints || this.initialPoints;
    const penaltyPoints = Math.floor(basePoints * penaltyRate);

    team.score = Math.max(0, team.score - penaltyPoints);
    if (team.jeopardyScore !== undefined) {
      team.jeopardyScore = Math.max(0, team.jeopardyScore - penaltyPoints);
    }

    const hintRecord = {
      teamId,
      teamName: team.name,
      challengeId,
      challengeName: challenge.name,
      tier,
      penaltyPoints,
      unlockedAt: new Date().toISOString()
    };

    team.unlockedHints.push(hintRecord);
    this.broadcastEvent('HINT_UNLOCKED', hintRecord);

    logger.info('TOURNAMENT:HINT', `Team '${team.name}' unlocked Tier ${tier} hint on '${challengeId}' (-${penaltyPoints} pts)`);
    return {
      success: true,
      alreadyUnlocked: false,
      ...hintRecord,
      remainingScore: team.score
    };
  }

  /**
   * Get time series score progression points for dynamic graphing
   */
  getScoreProgressionData() {
    const start = this.startTime || Date.now() - 3600000;
    const series = {};

    for (const team of this.teams.values()) {
      series[team.id] = {
        teamId: team.id,
        teamName: team.name,
        points: [{ elapsedMinutes: 0, score: 0 }]
      };
    }

    // Sort all solves chronologically
    const sortedSolves = [...this.solves].sort((a, b) => a.timestamp - b.timestamp);
    const runningScores = {};

    for (const solve of sortedSolves) {
      const elapsedMinutes = Math.max(0, Math.round((solve.timestamp - start) / 60000));
      runningScores[solve.teamId] = (runningScores[solve.teamId] || 0) + solve.points;

      if (series[solve.teamId]) {
        series[solve.teamId].points.push({
          elapsedMinutes,
          score: runningScores[solve.teamId],
          challengeId: solve.challengeId,
          badge: solve.bloodBadge
        });
      }
    }

    // Add current final score point
    const currentElapsed = Math.max(1, Math.round((Date.now() - start) / 60000));
    for (const team of this.teams.values()) {
      const lastPt = series[team.id].points[series[team.id].points.length - 1];
      if (lastPt.elapsedMinutes !== currentElapsed) {
        series[team.id].points.push({
          elapsedMinutes: currentElapsed,
          score: team.score
        });
      }
    }

    return Object.values(series);
  }

  /**
   * Render dynamic SVG polyline line chart showing score progression over tournament elapsed time
   */
  renderScoreCurvesSvg({ width = 700, height = 260 } = {}) {
    const seriesList = this.getScoreProgressionData();
    const margin = { top: 20, right: 120, bottom: 30, left: 50 };
    const chartW = width - margin.left - margin.right;
    const chartH = height - margin.top - margin.bottom;

    let maxScore = 100;
    let maxTime = 10;

    for (const s of seriesList) {
      for (const pt of s.points) {
        if (pt.score > maxScore) maxScore = pt.score;
        if (pt.elapsedMinutes > maxTime) maxTime = pt.elapsedMinutes;
      }
    }

    const COLORS = ['#00e5ff', '#ff007f', '#00ff66', '#ffb700', '#9d00ff', '#ffffff'];

    const linesSvg = [];
    seriesList.forEach((s, idx) => {
      const color = COLORS[idx % COLORS.length];
      const coords = s.points.map(pt => {
        const x = margin.left + Math.round((pt.elapsedMinutes / maxTime) * chartW);
        const y = margin.top + chartH - Math.round((pt.score / maxScore) * chartH);
        return `${x},${y}`;
      });

      const polyline = `<polyline fill="none" stroke="${color}" stroke-width="2.5" points="${coords.join(' ')}" />`;
      const lastPt = s.points[s.points.length - 1];
      const lastX = margin.left + Math.round((lastPt.elapsedMinutes / maxTime) * chartW) + 6;
      const lastY = margin.top + chartH - Math.round((lastPt.score / maxScore) * chartH) + 4;
      const safeTeamName = String(s.teamName || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&apos;');
      const label = `<text x="${lastX}" y="${lastY}" fill="${color}" font-family="monospace" font-size="10" font-weight="bold">${safeTeamName} (${lastPt.score})</text>`;

      linesSvg.push(polyline);
      linesSvg.push(label);
    });

    return `
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" style="background:#0a0c10; border-radius:6px;">
  <!-- Grid lines -->
  <line x1="${margin.left}" y1="${margin.top + chartH}" x2="${margin.left + chartW}" y2="${margin.top + chartH}" stroke="#22272e" stroke-width="1"/>
  <line x1="${margin.left}" y1="${margin.top}" x2="${margin.left}" y2="${margin.top + chartH}" stroke="#22272e" stroke-width="1"/>
  <!-- Axes labels -->
  <text x="${margin.left}" y="${margin.top - 6}" fill="#768390" font-family="monospace" font-size="10">POINTS (${maxScore})</text>
  <text x="${margin.left + chartW}" y="${margin.top + chartH + 20}" fill="#768390" font-family="monospace" font-size="10">TIME (${maxTime}m)</text>
  <!-- Curves -->
  ${linesSvg.join('\n  ')}
</svg>`.trim();
  }

  /**
   * Get 2D solve matrix (Teams x Challenges)
   */
  getSolveMatrix() {
    const chals = Array.from(this.challenges.values());
    const matrix = [];

    for (const team of this.teams.values()) {
      const row = {
        teamId: team.id,
        teamName: team.name,
        score: team.score,
        challenges: {}
      };

      for (const chal of chals) {
        const solve = this.solves.find(s => s.teamId === team.id && s.challengeId === chal.id);
        if (solve) {
          row.challenges[chal.id] = {
            solved: true,
            badge: solve.bloodBadge || '✔',
            points: solve.points,
            solveTime: solve.timestamp
          };
        } else {
          row.challenges[chal.id] = {
            solved: false,
            badge: null
          };
        }
      }

      matrix.push(row);
    }

    matrix.sort((a, b) => b.score - a.score);
    return {
      challenges: chals.map(c => ({ id: c.id, name: c.name, category: c.category, points: c.currentPoints })),
      matrix
    };
  }

  /**
   * Export complete tournament state to JSON
   */
  exportState() {
    return {
      id: this.id,
      title: this.title,
      modes: this.modes,
      activeMode: this.activeMode,
      state: this.state,
      initialPoints: this.initialPoints,
      minimumPoints: this.minimumPoints,
      decaySolves: this.decaySolves,
      createdAt: this.createdAt,
      startTime: this.startTime,
      freezeTime: this.freezeTime,
      endTime: this.endTime,
      // Team tokens and challenge default flags are stripped before the
      // state can be persisted: they are live credentials/answers, and
      // the state file must additionally be written 0600 (see
      // writeTournamentStateFile in tournament-state.js). This follows the
      // KotH proof-token pattern — hillProofTokens live outside the
      // exported state for exactly this reason.
      teams: Array.from(this.teams.values(), (t) => {
        const { token, ...rest } = t;
        return rest;
      }),
      challenges: Array.from(this.challenges.values(), (c) => {
        const { defaultFlag, ...rest } = c;
        return rest;
      }),
      solves: this.solves,
      announcements: this.announcements,
      alerts: this.alerts,
      // adState services can carry defaultFlag/flag/token material (the
      // AD vault flag): strip it the same way, or exportState would
      // persist exactly what the teams/challenges stripping removed.
      adState: {
        ...this.adState,
        services: (this.adState.services || []).map((s) => {
          const { defaultFlag, flag, token, ...rest } = s || {};
          return rest;
        })
      },
      kothState: this.kothState
    };
  }
}
