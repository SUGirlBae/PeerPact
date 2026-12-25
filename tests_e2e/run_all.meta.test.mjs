import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startHubTeam } from './lib/scenario.mjs';

import {
  discoverTests,
  evaluateRun,
  formatRunReport,
  parseTap,
  validateQuarantine,
} from './lib/tap-gates.mjs';

const NOW = '2026-12-18T00:00:00.000Z';
const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXPECTED = JSON.parse(readFileSync(path.join(TESTS_DIR, 'expected-manifest.json'), 'utf8'));
const ALL_CODES = [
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
];

function tap(outcomes, summary = {}) {
  const counts = {
    tests: outcomes.length,
    pass: outcomes.filter((line) => /^ok\b/.test(line) && !/#\s+(SKIP|TODO|CANCELLED)\b/i.test(line)).length,
    fail: outcomes.filter((line) => /^not ok\b/.test(line) && !/#\s+(SKIP|TODO|CANCELLED)\b/i.test(line)).length,
    cancelled: outcomes.filter((line) => /#\s+CANCELLED\b/i.test(line)).length,
    skipped: outcomes.filter((line) => /#\s+SKIP\b/i.test(line)).length,
    todo: outcomes.filter((line) => /#\s+TODO\b/i.test(line)).length,
  };
  return [
    'TAP version 13',
    ...outcomes,
    `1..${outcomes.length}`,
    ...Object.entries({ ...counts, ...summary }).map(([key, value]) => `# ${key} ${value}`),
    '# duration_ms 1',
  ].join('\n');
}

function parsed(outcomes, summary) {
  return parseTap(tap(outcomes, summary));
}

function suite(testIds = ['alpha'], options = {}) {
  const outcomes = options.outcomes || testIds.map((id, index) => `ok ${index + 1} - ${id}`);
  const file = options.file || 'tests_e2e/synthetic.test.mjs';
  return {
    file,
    exitCode: options.exitCode ?? (outcomes.some((line) => /^not ok\b/.test(line)
      && !/#\s+(SKIP|TODO|CANCELLED)\b/i.test(line)) ? 1 : 0),
    signal: null,
    durationMs: 1,
    parsed: options.parsed || parsed(outcomes, options.summary),
    stderr: options.stderr || '',
  };
}

function manifest(testIds = ['alpha']) {
  return { schemaVersion: 1, suites: [{ file: 'tests_e2e/synthetic.test.mjs', testIds }] };
}

function evaluate(options = {}) {
  return evaluateRun({
    suiteResults: options.suiteResults || [suite()],
    expectedManifest: options.expectedManifest || manifest(),
    quarantine: options.quarantine || { schemaVersion: 1, entries: [] },
    filtered: options.filtered || false,
    cleanupError: options.cleanupError || null,
    staleReport: options.staleReport || false,
    nowIso: NOW,
  });
}

function quarantineEntry(testId = 'alpha', expiry = '2027-01-01T00:00:00.000Z') {
  return { testId, issue: 'PP-1', owner: 'release', expiry, reason: 'upstream incident' };
}

test('manifest exactly matches all statically discovered real test IDs', () => {
  const discovered = discoverTests(TESTS_DIR);
  assert.deepEqual(discovered.failureReasons, []);
  assert.equal(discovered.selectedIds.length, 101);
  assert.equal(new Set(discovered.selectedIds).size, 101);
  assert.deepEqual(discovered.selectedIds, [...discovered.selectedIds].sort());
  const actual = Object.fromEntries(discovered.suites.map((entry) => [entry.file, entry.testIds]));
  const expected = Object.fromEntries(EXPECTED.suites.map((entry) => [entry.file, [...entry.testIds].sort()]));
  assert.deepEqual(actual, expected);
  assert.deepEqual(discoverTests(TESTS_DIR, { filter: 'definitely-no-such-test' }).failureReasons, ['zero_filter_match']);
});

test('parseTap reads only top-level outcomes, directives, plan, and consistent totals', () => {
  const result = parseTap([
    'TAP version 13',
    'ok 1 - alpha',
    '    not ok 1 - nested must be ignored',
    'ok 2 - beta # SKIP not supported here',
    'not ok 3 - gamma # TODO known upstream gap',
    'not ok 4 - delta # CANCELLED timeout',
    '1..4',
    '# tests 5',
    '# pass 1',
    '# fail 1',
    '# cancelled 1',
    '# skipped 1',
    '# todo 1',
    '# duration_ms 12.5',
  ].join('\n'));
  assert.deepEqual(result.failureReasons, []);
  assert.deepEqual(result.tests.map((entry) => [entry.testId, entry.status]), [
    ['alpha', 'pass'],
    ['beta', 'skip'],
    ['gamma', 'todo'],
    ['delta', 'cancelled'],
  ]);
  assert.deepEqual(result.totals, {
    total: 4, passed: 1, failed: 0, skipped: 1, cancelled: 1, todo: 1, durationMs: 12.5,
  });
});

test('parseTap accepts aggregate Node summary totals for nested subtests', () => {
  const result = parseTap([
    'TAP version 13',
    '# Subtest: parent',
    '    ok 1 - optional child # SKIP not installed',
    '    1..1',
    'ok 1 - parent',
    '1..1',
    '# tests 2',
    '# pass 1',
    '# fail 0',
    '# cancelled 0',
    '# skipped 1',
    '# todo 0',
    '# duration_ms 4',
  ].join('\n'));
  assert.deepEqual(result.failureReasons, []);
  assert.equal(result.totals.total, 1);
  assert.equal(result.totals.passed, 1);
  assert.equal(result.totals.skipped, 0);
});

test('validateQuarantine accepts schema 1 and detects malformed and expired entries', () => {
  assert.deepEqual(validateQuarantine({ schemaVersion: 1, entries: [quarantineEntry()] }, NOW).failureReasons, []);
  assert.ok(validateQuarantine({ schemaVersion: 1, entries: [quarantineEntry('alpha', '2026-01-01T00:00:00.000Z')] }, NOW)
    .failureReasons.includes('quarantine_expired'));
  assert.ok(validateQuarantine({ schemaVersion: 1, entries: [{ testId: 'alpha' }] }, NOW)
    .failureReasons.includes('quarantine_malformed'));
});

test('synthetic valid run is green and report provenance is preserved', () => {
  const evaluation = evaluate({ suiteResults: [suite(['alpha', 'beta'])], expectedManifest: manifest(['alpha', 'beta']) });
  assert.deepEqual(evaluation.failureReasons, []);
  assert.equal(evaluation.ok, true);
  assert.equal(evaluation.totals.total, 2);
  assert.equal(evaluation.totals.passed, 2);
  const report = formatRunReport({
    codeSha: 'a'.repeat(40),
    binaryProvenance: { path: 'C:/node/node.exe', sha256: 'b'.repeat(64) },
    command: ['node', 'tests_e2e/run_all.mjs'],
    envSummary: { platform: 'win32' },
    selectedIds: ['alpha', 'beta'],
    evaluation,
    suites: [suite(['alpha', 'beta'])],
  });
  assert.equal(report.ok, true);
  assert.equal(report.codeSha, 'a'.repeat(40));
  assert.equal(report.binaryProvenance.sha256, 'b'.repeat(64));
  assert.deepEqual(report.selectedIds, ['alpha', 'beta']);
  assert.equal(report.evaluation, evaluation);
});

test('aggregate TAP totals require nested outcome evidence', () => {
  const result = parseTap(tap(['ok 1 - alpha'], { tests: 2, pass: 2 }));
  assert.ok(result.failureReasons.includes('malformed_totals'));
});

test('manifest membership is enforced per suite, not only globally', () => {
  const expectedManifest = {
    schemaVersion: 1,
    suites: [
      { file: 'tests_e2e/a.test.mjs', testIds: ['alpha'] },
      { file: 'tests_e2e/b.test.mjs', testIds: ['beta'] },
    ],
  };
  const evaluation = evaluate({
    suiteResults: [
      suite(['beta'], { file: 'tests_e2e/a.test.mjs' }),
      suite(['alpha'], { file: 'tests_e2e/b.test.mjs' }),
    ],
    expectedManifest,
  });
  assert.ok(evaluation.failureReasons.includes('missing_expected_test_id'));
  assert.ok(evaluation.failureReasons.includes('unexpected_test_id'));
});

const invalidCases = [
  ['empty_plan', () => evaluate({
    suiteResults: [{ ...suite(), parsed: parseTap('TAP version 13\n1..0\n# tests 0\n# pass 0\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0') }],
    expectedManifest: { schemaVersion: 1, suites: [] },
  })],
  ['truncated_plan', () => evaluate({ suiteResults: [{ ...suite(), parsed: parseTap('TAP version 13\nok 1 - alpha') }] })],
  ['malformed_totals', () => evaluate({ suiteResults: [suite(['alpha'], { summary: { pass: 2 } })] })],
  ['unlisted_skip', () => evaluate({ suiteResults: [suite(['alpha'], { outcomes: ['ok 1 - alpha # SKIP unlisted'] })] })],
  ['all_skipped', () => evaluate({
    suiteResults: [suite(['alpha'], { outcomes: ['ok 1 - alpha # SKIP listed'] })],
    quarantine: { schemaVersion: 1, entries: [quarantineEntry()] },
  })],
  ['quarantine_expired', () => evaluate({
    quarantine: { schemaVersion: 1, entries: [quarantineEntry('alpha', '2026-01-01T00:00:00.000Z')] },
  })],
  ['quarantine_malformed', () => evaluate({ quarantine: { schemaVersion: 1, entries: [{ testId: 'alpha' }] } })],
  ['cancelled_test', () => evaluate({ suiteResults: [suite(['alpha'], { outcomes: ['not ok 1 - alpha # CANCELLED timeout'], exitCode: 0 })] })],
  ['failed_test', () => evaluate({ suiteResults: [suite(['alpha'], { outcomes: ['not ok 1 - alpha'] })] })],
  ['fail_with_cancel', () => evaluate({
    suiteResults: [suite(['alpha', 'beta'], {
      outcomes: ['not ok 1 - alpha', 'not ok 2 - beta # CANCELLED timeout'],
      exitCode: 1,
    })],
    expectedManifest: manifest(['alpha', 'beta']),
  })],
  ['missing_expected_test_id', () => evaluate({ expectedManifest: manifest(['alpha', 'beta']) })],
  ['unexpected_test_id', () => evaluate({ suiteResults: [suite(['alpha', 'beta'])] })],
  ['duplicate_test_id', () => evaluate({ suiteResults: [suite(['alpha'], { outcomes: ['ok 1 - alpha', 'ok 2 - alpha'] })] })],
  ['cleanup_failed', () => evaluate({ cleanupError: 'process survived' })],
  ['stale_report', () => evaluate({ staleReport: true })],
  ['zero_filter_match', () => evaluate({ suiteResults: [], filtered: true })],
  ['filtered_zero_executed', () => evaluate({
    suiteResults: [suite(['alpha'], { outcomes: ['ok 1 - alpha # SKIP listed'] })],
    quarantine: { schemaVersion: 1, entries: [quarantineEntry()] },
    filtered: true,
  })],
];

for (const [code, run] of invalidCases) {
  test(`invalid mode is fail-closed with exact code: ${code}`, () => {
    const evaluation = run();
    assert.equal(evaluation.ok, false);
    assert.ok(evaluation.failureReasons.includes(code), `${code} missing from ${evaluation.failureReasons.join(', ')}`);
    assert.ok(evaluation.failureReasons.every((reason) => ALL_CODES.includes(reason)));
    const report = formatRunReport({
      codeSha: 'a'.repeat(40), binaryProvenance: {}, command: [], envSummary: {}, selectedIds: [], evaluation, suites: [],
    });
    assert.equal(report.ok, false);
  });
}

// Fixture lifecycle contract only: no transport or node-process simulation evidence.
test('hub fixture startup failure cannot register a late sibling after cleanup', async () => {
  const attempted = [];
  const registered = new Set();
  let releaseLate;
  const late = new Promise(resolve => { releaseLate = resolve; });
  const fleet = {
    async node({ name }) {
      attempted.push(name);
      if (name === 'broken') throw new Error('synthetic startup failure');
      if (name === 'late') await late;
      registered.add(name);
      return { name };
    },
  };
  try {
    await assert.rejects(startHubTeam(fleet, [
      { name: 'hub' }, { name: 'broken' }, { name: 'late' },
    ]), /synthetic startup failure/);
    // Model the caller's fleet.stopAll() at the rejection boundary.
    registered.clear();
  } finally {
    releaseLate();
    await late;
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.equal(registered.size, 0, 'a sibling registered after cleanup');
  assert.deepEqual(attempted, ['hub', 'broken']);
});
