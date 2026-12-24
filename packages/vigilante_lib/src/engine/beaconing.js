/**
 * VIGILANTE Statistical C2 Beaconing & FFT Frequency-Domain Detector
 * Inter-arrival time (IAT) analysis, discrete Fourier transform periodicity scoring,
 * jitter estimation, and DNS tunneling Shannon entropy classifier.
 */

import { logger } from '../utils/logger.js';

/**
 * Calculate Inter-Arrival Time (IAT) deltas and distribution statistics for a sequence of flow events
 * @param {Array<Object|number|string>} flowEvents - Events with timestamps or numeric timestamps
 * @returns {Object} Interval statistics
 */
function parseTimestampMs(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return null;
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
    const parsed = Date.parse(trimmed);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

export function calculateInterArrivalTime(flowEvents = []) {
  const input = Array.isArray(flowEvents) ? flowEvents : [];
  // Invalid/missing timestamps are dropped and counted — never replaced
  // with Date.now(), which would fabricate intervals.
  const timestamps = [];
  let droppedInvalidCount = 0;
  for (const evt of input) {
    let ts = null;
    if (typeof evt === 'number' || typeof evt === 'string') ts = parseTimestampMs(evt);
    else if (evt && typeof evt === 'object') ts = parseTimestampMs(evt.timestamp ?? evt.time);
    if (ts === null) droppedInvalidCount++;
    else timestamps.push(ts);
  }
  timestamps.sort((a, b) => a - b);

  if (timestamps.length < 2) {
    return {
      intervals: [],
      mean: 0,
      variance: 0,
      stdDev: 0,
      min: 0,
      max: 0,
      count: 0,
      inputCount: input.length,
      validCount: timestamps.length,
      droppedInvalidCount
    };
  }

  const intervals = [];
  for (let i = 1; i < timestamps.length; i++) {
    intervals.push((timestamps[i] - timestamps[i - 1]) / 1000);
  }

  const count = intervals.length;
  const sum = intervals.reduce((acc, v) => acc + v, 0);
  const mean = sum / count;

  const variance = intervals.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / count;
  const stdDev = Math.sqrt(variance);

  return {
    intervals,
    mean: Number(mean.toFixed(2)),
    variance: Number(variance.toFixed(2)),
    stdDev: Number(stdDev.toFixed(2)),
    min: Number(Math.min(...intervals).toFixed(2)),
    max: Number(Math.max(...intervals).toFixed(2)),
    count,
    inputCount: input.length,
    validCount: timestamps.length,
    droppedInvalidCount
  };
}

function statsFromIntervals(intervals) {
  const count = intervals.length;
  const mean = count > 0 ? intervals.reduce((a, b) => a + b, 0) / count : 0;
  const variance = count > 0
    ? intervals.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / count
    : 0;
  return {
    intervals,
    mean,
    variance,
    stdDev: Math.sqrt(variance),
    min: count > 0 ? Math.min(...intervals) : 0,
    max: count > 0 ? Math.max(...intervals) : 0,
    count
  };
}

/**
 * Detect periodic C2 beaconing using Discrete Fourier Transform (DFT) and Jitter analysis
 * @param {Array<number>|Object} intervalsOrStats - Sequence of seconds or output of calculateInterArrivalTime
 * @param {Object} options - { jitterThreshold, minConfidence }
 * @returns {Object} Beaconing assessment
 */
export function detectBeaconingPeriodicity(intervalsOrStats = [], options = {}) {
  let stats;
  let intervals;
  let droppedInvalidCount = 0;

  if (Array.isArray(intervalsOrStats)) {
    // Array input is intervals in seconds. Stats (incl. min/max) are
    // computed from the intervals themselves; invalid entries dropped.
    intervals = intervalsOrStats.filter(v => typeof v === 'number' && Number.isFinite(v) && v >= 0);
    droppedInvalidCount = intervalsOrStats.length - intervals.length;
    stats = statsFromIntervals(intervals);
  } else {
    const provided = intervalsOrStats || {};
    droppedInvalidCount = provided.droppedInvalidCount || 0;
    if (Array.isArray(provided.intervals) && provided.intervals.length > 0) {
      intervals = provided.intervals.filter(v => typeof v === 'number' && Number.isFinite(v) && v >= 0);
      droppedInvalidCount += provided.intervals.length - intervals.length;
      stats = statsFromIntervals(intervals);
    } else {
      stats = provided;
      intervals = [];
    }
  }

  if (!intervals || intervals.length < 3) {
    return {
      isBeaconing: false,
      confidence: 0,
      dominantIntervalSec: 0,
      jitterPercent: 0,
      droppedInvalidCount,
      reason: 'Insufficient samples for statistical periodicity calculation (minimum 3 intervals required)'
    };
  }

  // 1. Jitter Ratio = stdDev / mean
  const jitterRatio = stats.mean > 0 ? stats.stdDev / stats.mean : 1.0;
  const jitterPercent = Number((jitterRatio * 100).toFixed(1));

  // 2. Discrete Fourier Transform (DFT) Spectral Peak Concentration
  const N = intervals.length;
  let maxMagnitude = 0;
  let dominantFreqIdx = 0;
  let totalEnergy = 0;

  // Evaluate across frequency spectrum (k = 1 to N/2)
  for (let k = 1; k <= Math.floor(N / 2); k++) {
    let re = 0;
    let im = 0;
    for (let n = 0; n < N; n++) {
      const angle = (2 * Math.PI * k * n) / N;
      re += (intervals[n] - stats.mean) * Math.cos(angle);
      im -= (intervals[n] - stats.mean) * Math.sin(angle);
    }
    const magnitude = Math.sqrt(re * re + im * im);
    totalEnergy += magnitude * magnitude;
    if (magnitude > maxMagnitude) {
      maxMagnitude = magnitude;
      dominantFreqIdx = k;
    }
  }

  // Zero spectral energy means (near-)constant intervals: there is no
  // variation to distribute across frequencies, which is itself the
  // strongest periodicity signal, so concentration is treated as 1.
  const spectralConcentration = totalEnergy > 0 ? (maxMagnitude * maxMagnitude) / totalEnergy : 1;

  // 3. Composite Confidence Scoring: jitter tier, adjusted by DFT
  // spectral concentration. Periodically-modulated jitter (energy
  // concentrated at one frequency) raises confidence; spectrally flat
  // (stochastic) variation lowers it. Adjustment bounded to ±10.
  let jitterConfidence = 0;
  if (jitterRatio <= 0.05) {
    jitterConfidence = 98; // virtually zero jitter = robotic beacon
  } else if (jitterRatio <= 0.15) {
    jitterConfidence = 90; // typical C2 jitter (10-15%)
  } else if (jitterRatio <= 0.30) {
    jitterConfidence = 78; // moderate jitter (20-30%)
  } else if (jitterRatio <= 0.45) {
    jitterConfidence = 55; // high jitter or noisy traffic
  } else {
    jitterConfidence = Math.max(0, Math.round(40 * (1 - jitterRatio)));
  }
  const spectralAdjustment = Math.round((spectralConcentration - 0.5) * 20);
  let confidence = Math.max(0, Math.min(100, jitterConfidence + spectralAdjustment));

  // Adjust by sample count
  if (N >= 8) confidence = Math.min(100, confidence + 5);

  const isBeaconing = confidence >= (options.minConfidence ?? 65);
  const dominantIntervalSec = Number(stats.mean.toFixed(2));

  let severity = 'LOW';
  if (confidence >= 85) severity = 'CRITICAL';
  else if (confidence >= 70) severity = 'HIGH';
  else if (confidence >= 50) severity = 'MEDIUM';

  return {
    isBeaconing,
    confidence,
    jitterConfidence,
    spectralConcentration: Number(spectralConcentration.toFixed(3)),
    spectralAdjustment,
    dominantFrequencyIndex: dominantFreqIdx,
    dominantIntervalSec,
    jitterPercent,
    sampleCount: N,
    droppedInvalidCount,
    stats: {
      mean: stats.mean,
      stdDev: stats.stdDev,
      min: stats.min,
      max: stats.max
    },
    severity,
    mitreTechnique: 'T1071.001',
    description: isBeaconing
      ? `Persistent periodic beaconing detected with ~${dominantIntervalSec}s interval (±${jitterPercent}% jitter, spectral concentration ${spectralConcentration.toFixed(2)}, ${confidence}% confidence)`
      : `Traffic intervals appear stochastic/irregular (Jitter: ${jitterPercent}%, spectral concentration ${spectralConcentration.toFixed(2)})`
  };
}

/**
 * Compute 8-bit Shannon entropy on an arbitrary ASCII or UTF-8 string
 * @param {string} str - Target string
 * @returns {number} Entropy value in range [0.0, 8.0]
 */
export function calculateShannonEntropy(str = '') {
  if (!str || str.length === 0) return 0;

  const len = str.length;
  const frequencies = {};

  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }

  let entropy = 0;
  for (const count of Object.values(frequencies)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Number(entropy.toFixed(3));
}

/**
 * Detect DNS tunneling exfiltration by analyzing query subdomain entropy, length, and character frequency
 * @param {Array<string|Object>} dnsQueries - List of domains (e.g. 'c2exfil.a9f4c8b12.evil.com')
 * @param {Object} options - { entropyThreshold: 3.8, lengthThreshold: 30 }
 * @returns {Object} DNS Tunneling findings
 */
export function detectDnsTunneling(dnsQueries = [], options = {}) {
  const entropyThreshold = options.entropyThreshold || 3.8;
  const lengthThreshold = options.lengthThreshold || 25;
  const flagged = [];

  for (const item of dnsQueries) {
    const query = typeof item === 'string' ? item : (item.domain || item.query || item.name || '');
    if (!query) continue;

    const parts = query.split('.');
    if (parts.length < 2) continue;

    // Subdomain is everything except the root and TLD
    const subdomain = parts.slice(0, -2).join('.');
    const entropy = calculateShannonEntropy(subdomain);
    const subLength = subdomain.length;

    // Check for high entropy & long subdomain labels typical of DNS exfiltration
    if ((entropy >= entropyThreshold && subLength >= 12) || subLength >= lengthThreshold) {
      flagged.push({
        query,
        subdomain,
        entropy,
        subdomainLength: subLength,
        severity: entropy >= 4.2 || subLength >= 40 ? 'CRITICAL' : 'HIGH',
        mitreTechnique: 'T1071.004', // DNS Data Exfiltration / C2
        reason: `High entropy (${entropy}) and label length (${subLength}) indicative of encoded DNS tunneling payload`
      });
    }
  }

  return {
    totalQueries: dnsQueries.length,
    flaggedCount: flagged.length,
    hasTunnelingThreat: flagged.length > 0,
    anomalies: flagged
  };
}
