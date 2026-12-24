import fs from 'node:fs';
import path from 'node:path';
import { writeFileAtomic } from './atomic-write.mjs';

export const RELEASE_STATE_SCHEMA_VERSION = 1;

function coded(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

export function defaultReleaseState() {
  return {
    schemaVersion: 1,
    channel: 'stable',
    installedTag: null,
    installedVersion: null,
    installedCommit: null,
    installedDigest: null,
    lastKnownGood: null,
    pendingTransaction: null,
    allowDowngrade: false,
    updatedAt: null,
  };
}

export function parseSemver(value) {
  if (typeof value !== 'string') throw coded('invalid_semver', 'Semantic version must be a string');
  const input = value.trim();
  const match = /^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(input);
  if (!match) throw coded('invalid_semver', `Invalid semantic version: ${value}`);
  const numbers = match.slice(1, 4).map(Number);
  if (numbers.some((number) => !Number.isSafeInteger(number))) {
    throw coded('invalid_semver', `Semantic version component is too large: ${value}`);
  }
  const prerelease = match[4]
    ? match[4].split('.').map((part) => (/^(?:0|[1-9]\d*)$/.test(part) ? Number(part) : part))
    : [];
  return {
    major: numbers[0],
    minor: numbers[1],
    patch: numbers[2],
    prerelease,
    version: `${numbers.join('.')}${match[4] ? `-${match[4]}` : ''}`,
  };
}

export function compareSemver(left, right) {
  const a = typeof left === 'object' && left !== null ? left : parseSemver(left);
  const b = typeof right === 'object' && right !== null ? right : parseSemver(right);
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  }
  if (a.prerelease.length === 0 || b.prerelease.length === 0) {
    if (a.prerelease.length === b.prerelease.length) return 0;
    return a.prerelease.length === 0 ? 1 : -1;
  }
  const length = Math.max(a.prerelease.length, b.prerelease.length);
  for (let index = 0; index < length; index += 1) {
    if (index >= a.prerelease.length) return -1;
    if (index >= b.prerelease.length) return 1;
    const x = a.prerelease[index];
    const y = b.prerelease[index];
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return -1;
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

export function evaluateVersionTransition(options = {}) {
  const channel = options.channel ?? 'stable';
  if (channel !== 'stable' && channel !== 'beta') throw coded('invalid_release_channel', `Invalid release channel: ${channel}`);
  const next = parseSemver(options.nextVersion ?? options.installedVersion);
  if (channel === 'stable' && next.prerelease.length > 0) {
    return { ok: false, allowed: false, code: 'prerelease_disallowed_on_stable', kind: 'prerelease', comparison: null };
  }
  const currentValue = typeof options.currentVersion === 'string' ? options.currentVersion.trim() : '';
  if (!currentValue) return { ok: true, allowed: true, code: null, kind: 'install', comparison: null };
  const current = parseSemver(currentValue);
  const comparison = compareSemver(next, current);
  const kind = comparison < 0 ? 'downgrade' : comparison > 0 ? 'upgrade' : 'same';
  if (comparison < 0 && options.allowDowngrade !== true) {
    return { ok: false, allowed: false, code: 'downgrade_blocked', kind, comparison };
  }
  return { ok: true, allowed: true, code: null, kind, comparison };
}

function validateNullableString(value, field, { digest = false } = {}) {
  if (value === null) return;
  if (typeof value !== 'string' || (digest ? !/^[a-f0-9]{64}$/.test(value) : value.trim() === '')) {
    throw coded('invalid_release_state', `Invalid release state field: ${field}`);
  }
}

function validateGeneration(value, field) {
  if (value === null || value === undefined) return;
  if (typeof value !== 'object' || Array.isArray(value)) throw coded('invalid_release_state', `${field} must be an object or null`);
  for (const name of ['tag', 'version', 'commit']) validateNullableString(value[name] ?? null, `${field}.${name}`);
  validateNullableString(value.digest ?? null, `${field}.digest`, { digest: true });
  if (value.channel !== undefined && value.channel !== 'stable' && value.channel !== 'beta') {
    throw coded('invalid_release_state', `${field}.channel must be stable or beta`);
  }
  for (const name of ['verifiedAt', 'txId', 'platform', 'arch']) {
    if (value[name] !== undefined && value[name] !== null && typeof value[name] !== 'string') {
      throw coded('invalid_release_state', `${field}.${name} must be a string or null`);
    }
  }
  for (const name of ['binaryManifest', 'pluginManifest']) {
    if (value[name] === undefined || value[name] === null) continue;
    const manifest = value[name];
    if (typeof manifest !== 'object' || Array.isArray(manifest)) {
      throw coded('invalid_release_state', `${field}.${name} is malformed`);
    }
    if (Array.isArray(manifest.entries)) {
      if (manifest.sha256 !== undefined && !/^[a-f0-9]{64}$/.test(manifest.sha256)) {
        throw coded('invalid_release_state', `${field}.${name} is malformed`);
      }
      for (const entry of manifest.entries) {
        if (!entry || typeof entry !== 'object' || typeof entry.path !== 'string' || !entry.path
          || !/^[a-f0-9]{64}$/.test(entry.sha256) || !Number.isSafeInteger(entry.size) || entry.size < 0) {
          throw coded('invalid_release_state', `${field}.${name} has an invalid entry`);
        }
      }
    } else {
      const entries = Object.entries(manifest);
      if (entries.length === 0) {
        throw coded('invalid_release_state', `${field}.${name} is malformed`);
      }
      for (const [entryPath, entryHash] of entries) {
        if (!entryPath || typeof entryHash !== 'string' || !/^[a-f0-9]{64}$/.test(entryHash)) {
          throw coded('invalid_release_state', `${field}.${name} is malformed`);
        }
      }
    }
  }
  if (value.attestationRef !== undefined && value.attestationRef !== null
    && (typeof value.attestationRef !== 'object' || Array.isArray(value.attestationRef))) {
    throw coded('invalid_release_state', `${field}.attestationRef must be an object or null`);
  }
}

export function validateReleaseState(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value.schemaVersion !== 1) {
    throw coded('invalid_release_state', 'Release state must use schemaVersion 1');
  }
  if (value.channel !== 'stable' && value.channel !== 'beta') {
    throw coded('invalid_release_state', 'Release state channel must be stable or beta');
  }
  for (const field of ['installedTag', 'installedVersion', 'installedCommit']) {
    validateNullableString(value[field] ?? null, field);
  }
  validateNullableString(value.installedDigest ?? null, 'installedDigest', { digest: true });
  if (value.allowDowngrade !== undefined && typeof value.allowDowngrade !== 'boolean') {
    throw coded('invalid_release_state', 'allowDowngrade must be false unless explicitly enabled');
  }
  if (value.updatedAt !== null && value.updatedAt !== undefined && typeof value.updatedAt !== 'string') {
    throw coded('invalid_release_state', 'updatedAt must be an ISO timestamp or null');
  }
  validateGeneration(value.lastKnownGood, 'lastKnownGood');
  validateGeneration(value.previousGeneration, 'previousGeneration');
  if (value.pendingTransaction !== null && value.pendingTransaction !== undefined) {
    const pending = value.pendingTransaction;
    if ((typeof pending !== 'string' || pending.trim() === '') && (typeof pending !== 'object' || Array.isArray(pending))) {
      throw coded('invalid_release_state', 'pendingTransaction must be a transaction ID, object, or null');
    }
  }
  return true;
}

export function loadReleaseState(filePath) {
  if (typeof filePath !== 'string' || filePath.trim() === '') throw coded('invalid_release_state_path', 'Release state path is required');
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return defaultReleaseState();
    throw error;
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw coded('invalid_release_state', `Cannot parse release state: ${error.message}`);
  }
  const state = { ...defaultReleaseState(), ...parsed };
  validateReleaseState(state);
  return state;
}

export function saveReleaseState(filePath, value, options = {}) {
  const state = { ...defaultReleaseState(), ...value };
  if (options.touch === true || state.updatedAt === null && options.setUpdatedAt === true) {
    state.updatedAt = options.now ?? new Date().toISOString();
  }
  validateReleaseState(state);
  const parent = path.dirname(path.resolve(filePath));
  fs.mkdirSync(parent, { recursive: true });
  writeFileAtomic(filePath, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8' });
  return state;
}

export const load = loadReleaseState;
export const save = saveReleaseState;
