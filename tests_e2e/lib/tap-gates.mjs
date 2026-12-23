import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const FAILURE_CODES = Object.freeze([
  'empty_plan',
  'truncated_plan',
  'malformed_totals',
  'unlisted_skip',
  'all_skipped',
  'quarantine_expired',
  'quarantine_malformed',
  'cancelled_test',
  'failed_test',
  'fail_with_cancel',
  'missing_expected_test_id',
  'unexpected_test_id',
  'duplicate_test_id',
  'cleanup_failed',
  'stale_report',
  'zero_filter_match',
  'filtered_zero_executed',
]);

const FAILURE_ORDER = new Map(FAILURE_CODES.map((code, index) => [code, index]));
const SUMMARY_KEYS = Object.freeze(['tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo']);
const QUARANTINE_KEYS = Object.freeze(['expiry', 'issue', 'owner', 'reason', 'testId']);

function orderedReasons(reasons) {
  return [...new Set(reasons)].sort((a, b) => {
    const left = FAILURE_ORDER.has(a) ? FAILURE_ORDER.get(a) : FAILURE_CODES.length;
    const right = FAILURE_ORDER.has(b) ? FAILURE_ORDER.get(b) : FAILURE_CODES.length;
    return left - right || a.localeCompare(b);
  });
}

function emptyTotals() {
  return { total: 0, passed: 0, failed: 0, skipped: 0, cancelled: 0, todo: 0, durationMs: null };
}

function normalizeFile(file) {
  return String(file || '').replaceAll('\\', '/').replace(/^\.\//, '');
}

/** Parse top-level TAP outcomes without trusting the child process exit code. */
export function parseTap(stdout) {
  const tests = [];
  const aggregateTotals = emptyTotals();
  const reasons = [];
  const summary = Object.create(null);
  const seenIds = new Set();
  const seenNumbers = new Set();
  const plans = [];
  let malformedTotals = false;
  let durationMs = null;

  for (const line of String(stdout || '').split(/\r?\n/)) {
    const planMatch = line.match(/^1\.\.(\d+)(?:\s+#.*)?$/);
    if (planMatch) {
      plans.push(Number(planMatch[1]));
      continue;
    }

    const outcomeMatch = line.match(/^(\s*)(ok|not ok)\s+(\d+)(?:\s+-\s*|\s+)(.*)$/i);
    if (outcomeMatch) {
      const number = Number(outcomeMatch[3]);
      const rest = outcomeMatch[4];
      const directiveMatch = rest.match(/\s+#\s+(SKIP|TODO|CANCELLED)\b/i);
      const directive = directiveMatch ? directiveMatch[1].toUpperCase() : null;
      const testId = (directiveMatch ? rest.slice(0, directiveMatch.index) : rest).trim();
      let status = outcomeMatch[2].toLowerCase() === 'ok' ? 'pass' : 'fail';
      if (directive === 'SKIP') status = 'skip';
      else if (directive === 'TODO') status = 'todo';
      else if (directive === 'CANCELLED') status = 'cancelled';
      aggregateTotals.total += 1;
      if (status === 'pass') aggregateTotals.passed += 1;
      else if (status === 'fail') aggregateTotals.failed += 1;
      else if (status === 'skip') aggregateTotals.skipped += 1;
      else if (status === 'cancelled') aggregateTotals.cancelled += 1;
      else if (status === 'todo') aggregateTotals.todo += 1;
      // Nested outcomes validate aggregate summary totals, but are not gated as top-level IDs.
      if (outcomeMatch[1] !== '') continue;
      if (!testId) malformedTotals = true;
      if (seenIds.has(testId)) reasons.push('duplicate_test_id');
      if (seenNumbers.has(number)) malformedTotals = true;
      seenIds.add(testId);
      seenNumbers.add(number);
      tests.push({ testId, name: testId, number, status, directive });
      continue;
    }

    const statMatch = line.match(/^#\s+(tests|pass|fail|cancelled|skipped|todo|duration_ms)\s+(\S+)\s*$/i);
    if (!statMatch) continue;
    const key = statMatch[1].toLowerCase();
    const rawValue = statMatch[2];
    const value = Number(rawValue);
    const valid = key === 'duration_ms'
      ? Number.isFinite(value) && value >= 0
      : Number.isSafeInteger(value) && value >= 0;
    if (!valid || Object.hasOwn(summary, key)) {
      malformedTotals = true;
      continue;
    }
    summary[key] = value;
  }

  const totals = emptyTotals();
  totals.total = tests.length;
  for (const entry of tests) {
    if (entry.status === 'pass') totals.passed += 1;
    else if (entry.status === 'fail') totals.failed += 1;
    else if (entry.status === 'skip') totals.skipped += 1;
    else if (entry.status === 'cancelled') totals.cancelled += 1;
    else if (entry.status === 'todo') totals.todo += 1;
  }

  if (plans.length === 0) reasons.push('truncated_plan');
  if (plans.length > 1) malformedTotals = true;
  const plan = plans.length > 0 ? plans[0] : null;
  if (plan === 0) reasons.push('empty_plan');
  if (plan !== null && tests.length < plan) reasons.push('truncated_plan');
  if (plan !== null && tests.length > plan) malformedTotals = true;

  const summaryToTotal = {
    tests: 'total', pass: 'passed', fail: 'failed', cancelled: 'cancelled', skipped: 'skipped', todo: 'todo',
  };
  for (const key of SUMMARY_KEYS) {
    // Node's summary covers top-level and nested outcomes; both were counted above.
    if (Object.hasOwn(summary, key) && summary[key] !== aggregateTotals[summaryToTotal[key]]) malformedTotals = true;
  }
  if (Object.hasOwn(summary, 'duration_ms')) durationMs = summary.duration_ms;
  if (malformedTotals) reasons.push('malformed_totals');
  totals.durationMs = durationMs;

  return {
    plan,
    emptyPlan: plan === 0,
    tests,
    totals,
    ...totals,
    failureReasons: orderedReasons(reasons),
  };
}

/** Discover static node:test IDs in deterministic file/ID order. */
export function discoverTests(dir, { filter = '' } = {}) {
  const names = readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^tier[1-4]_.*\.test\.mjs$/.test(entry.name))
    .map((entry) => entry.name)
    .sort();
  const suites = names.map((name) => {
    const source = readFileSync(path.join(dir, name), 'utf8');
    const ids = [];
    const declaration = /(?:^|\n)\s*test\s*\(\s*(['"])([^'"]+)\1/g;
    for (const match of source.matchAll(declaration)) ids.push(match[2]);
    ids.sort();
    const testIds = filter === '' ? ids : ids.filter((id) => id.includes(filter));
    return {
      tier: Number(name.match(/^tier([1-4])_/)[1]),
      name,
      file: `tests_e2e/${name}`,
      relPath: `tests_e2e/${name}`,
      absPath: path.join(dir, name),
      testIds,
    };
  });
  const selectedIds = suites.flatMap((suite) => suite.testIds).sort();
  const failureReasons = [];
  if (filter !== '' && selectedIds.length === 0) failureReasons.push('zero_filter_match');
  if (new Set(selectedIds).size !== selectedIds.length) failureReasons.push('duplicate_test_id');
  return { suites, selectedIds, failureReasons: orderedReasons(failureReasons) };
}

/** Validate quarantine data and return only well-formed, unexpired entries. */
export function validateQuarantine(quarantine, nowIso) {
  const reasons = [];
  const entries = [];
  const seenIds = new Set();
  const nowMs = nowIso === undefined ? null : Date.parse(nowIso);
  if (nowIso !== undefined && !Number.isFinite(nowMs)) reasons.push('quarantine_malformed');
  if (!quarantine || typeof quarantine !== 'object' || Array.isArray(quarantine)
    || quarantine.schemaVersion !== 1 || !Array.isArray(quarantine.entries)) {
    return { ok: false, entries, failureReasons: ['quarantine_malformed'] };
  }

  for (const entry of quarantine.entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      reasons.push('quarantine_malformed');
      continue;
    }
    const keys = Object.keys(entry).sort();
    const exactKeys = keys.length === QUARANTINE_KEYS.length
      && keys.every((key, index) => key === QUARANTINE_KEYS[index]);
    const stringsValid = ['testId', 'issue', 'owner', 'expiry', 'reason']
      .every((key) => typeof entry[key] === 'string' && entry[key].trim() !== '');
    if (!exactKeys || !stringsValid || seenIds.has(entry.testId)) {
      reasons.push('quarantine_malformed');
      continue;
    }
    seenIds.add(entry.testId);
    const expiryMs = Date.parse(entry.expiry);
    if (!Number.isFinite(expiryMs)) {
      reasons.push('quarantine_malformed');
      continue;
    }
    if (nowMs !== null && expiryMs <= nowMs) {
      reasons.push('quarantine_expired');
      continue;
    }
    entries.push({ ...entry });
  }
  const failureReasons = orderedReasons(reasons);
  return { ok: failureReasons.length === 0, entries, failureReasons };
}

function manifestEntries(expectedManifest) {
  if (!expectedManifest || expectedManifest.schemaVersion !== 1) return [];
  if (Array.isArray(expectedManifest.suites)) {
    return expectedManifest.suites.map((suite) => ({
      file: normalizeFile(suite.file),
      testIds: Array.isArray(suite.testIds) ? suite.testIds.map(String) : [],
    }));
  }
  if (expectedManifest.suites && typeof expectedManifest.suites === 'object') {
    return Object.entries(expectedManifest.suites).map(([file, testIds]) => ({
      file: normalizeFile(file), testIds: Array.isArray(testIds) ? testIds.map(String) : [],
    }));
  }
  return [];
}

function parsedSuite(suite) {
  if (suite && suite.parsed && Array.isArray(suite.parsed.tests)) return suite.parsed;
  if (suite && suite.tap && Array.isArray(suite.tap.tests)) return suite.tap;
  if (suite && typeof suite.rawTap === 'string') return parseTap(suite.rawTap);
  if (suite && Array.isArray(suite.tests)) {
    const tests = suite.tests.map((entry, index) => ({
      testId: String(entry.testId ?? entry.name ?? ''),
      name: String(entry.testId ?? entry.name ?? ''),
      number: entry.number ?? index + 1,
      status: entry.status === 'skipped' ? 'skip' : entry.status,
      directive: entry.directive || null,
    }));
    return { plan: tests.length, tests, failureReasons: [], totals: emptyTotals() };
  }
  return { plan: null, tests: [], failureReasons: ['truncated_plan'], totals: emptyTotals() };
}

/** Evaluate all anti-green gates. Quarantine excuses listed skips only. */
export function evaluateRun({
  suiteResults = [],
  expectedManifest,
  quarantine = { schemaVersion: 1, entries: [] },
  filtered = false,
  cleanupError = null,
  staleReport = false,
  nowIso,
} = {}) {
  const reasons = [];
  const quarantineValidation = validateQuarantine(quarantine, nowIso);
  reasons.push(...quarantineValidation.failureReasons);
  const quarantineById = new Map(quarantineValidation.entries.map((entry) => [entry.testId, entry]));
  const quarantineUsed = new Set();
  const totals = { files: suiteResults.length, ...emptyTotals(), durationMs: 0 };
  const actualIds = [];
  const actualByFile = new Map();

  for (const suite of suiteResults) {
    const parsed = parsedSuite(suite);
    reasons.push(...parsed.failureReasons || []);
    const file = normalizeFile(suite.file || suite.relPath || suite.name);
    const idsForFile = actualByFile.get(file) || [];
    actualByFile.set(file, idsForFile);
    for (const test of parsed.tests) {
      const testId = String(test.testId ?? test.name ?? '');
      const status = test.status === 'skipped' ? 'skip' : test.status;
      actualIds.push(testId);
      idsForFile.push(testId);
      totals.total += 1;
      if (status === 'pass') totals.passed += 1;
      else if (status === 'fail') totals.failed += 1;
      else if (status === 'cancelled') totals.cancelled += 1;
      else if (status === 'todo') totals.todo += 1;
      else if (status === 'skip') {
        totals.skipped += 1;
        if (quarantineById.has(testId)) quarantineUsed.add(testId);
        else reasons.push('unlisted_skip');
      }
    }
    const duration = Number(suite.durationMs ?? parsed.totals?.durationMs ?? 0);
    if (Number.isFinite(duration) && duration >= 0) totals.durationMs += duration;
    if ((typeof suite.exitCode === 'number' && suite.exitCode !== 0)
      || suite.signal || suite.timedOut || suite.terminationFailed || suite.spawnError) {
      reasons.push('failed_test');
    }
  }

  if (totals.failed > 0) reasons.push('failed_test');
  if (totals.cancelled > 0) reasons.push('cancelled_test');
  if (totals.failed > 0 && totals.cancelled > 0) reasons.push('fail_with_cancel');
  if (totals.total > 0 && totals.skipped === totals.total) reasons.push('all_skipped');

  const seen = new Set();
  for (const testId of actualIds) {
    if (seen.has(testId)) reasons.push('duplicate_test_id');
    seen.add(testId);
  }
  const expectedEntries = manifestEntries(expectedManifest);
  const expectedIds = expectedEntries.flatMap((entry) => entry.testIds);
  const expectedSet = new Set(expectedIds);
  if (expectedSet.size !== expectedIds.length) reasons.push('duplicate_test_id');
  const expectedByFile = new Map();
  for (const entry of expectedEntries) {
    const ids = expectedByFile.get(entry.file) || new Set();
    for (const testId of entry.testIds) ids.add(testId);
    expectedByFile.set(entry.file, ids);
  }
  for (const [file, ids] of actualByFile) {
    const expectedForFile = expectedByFile.get(file) || new Set();
    for (const testId of ids) {
      if (!expectedForFile.has(testId)) reasons.push('unexpected_test_id');
    }
  }
  if (!filtered) {
    for (const entry of expectedEntries) {
      const actualForFile = new Set(actualByFile.get(entry.file) || []);
      for (const testId of entry.testIds) {
        if (!actualForFile.has(testId)) reasons.push('missing_expected_test_id');
      }
    }
    const manifestedFiles = new Set(expectedEntries.map((entry) => entry.file));
    for (const file of actualByFile.keys()) {
      if (!manifestedFiles.has(file)) reasons.push('unexpected_test_id');
    }
  }

  if (filtered && totals.total === 0) reasons.push('zero_filter_match');
  if (filtered && totals.total > 0 && totals.passed + totals.failed === 0) reasons.push('filtered_zero_executed');
  if (cleanupError) reasons.push('cleanup_failed');
  if (staleReport) reasons.push('stale_report');

  const failureReasons = orderedReasons(reasons);
  return {
    ok: failureReasons.length === 0,
    failureReasons,
    totals,
    quarantineUsed: [...quarantineUsed].sort(),
  };
}

/** The only top-level run verdict; callers must derive their exit code from this. */
export function formatRunReport({
  codeSha,
  binaryProvenance,
  command,
  envSummary,
  selectedIds,
  evaluation,
  suites,
} = {}) {
  if (!evaluation || typeof evaluation.ok !== 'boolean') throw new TypeError('evaluation.ok is required');
  return {
    schemaVersion: 1,
    ok: evaluation.ok,
    codeSha,
    binaryProvenance,
    command,
    envSummary,
    selectedIds: Array.isArray(selectedIds) ? [...selectedIds] : [],
    evaluation,
    suites: Array.isArray(suites) ? suites : [],
  };
}
