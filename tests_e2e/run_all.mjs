#!/usr/bin/env node
// Unified opaque-box E2E test runner for PeerPact (`tests_e2e/`).
// Supports: --tier <1|2|3|4|all>, --filter <substr>, --json, --help.

import { spawn } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const VALID_TIERS = new Set(['1', '2', '3', '4', 'all']);

function printHelp() {
  process.stdout.write(
    [
      'Usage: node tests_e2e/run_all.mjs [options]',
      '',
      'Options:',
      '  --tier <1|2|3|4|all>  Select test tier(s) to run (default: all)',
      '  --filter <substr>     Run only tests whose name contains <substr>',
      '  --json                Emit machine-readable JSON summary to stdout',
      '  --help, -h            Show this help text',
      '',
    ].join('\n'),
  );
}

function parseCliArgs(argv) {
  let tier = 'all';
  let filter = '';
  let json = false;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '--tier') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('--tier requires a value: 1 | 2 | 3 | 4 | all');
      }
      tier = next.trim().toLowerCase();
      i += 1;
    } else if (arg.startsWith('--tier=')) {
      tier = arg.slice('--tier='.length).trim().toLowerCase();
    } else if (arg === '--filter') {
      const next = argv[i + 1];
      if (next === undefined) {
        throw new Error('--filter requires a substring value');
      }
      filter = next;
      i += 1;
    } else if (arg.startsWith('--filter=')) {
      filter = arg.slice('--filter='.length);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (!VALID_TIERS.has(tier)) {
    throw new Error(`Invalid --tier '${tier}'; expected 1, 2, 3, 4, or all`);
  }

  return { tier, filter, json, help };
}

function discoverTestFiles(tier) {
  const entries = readdirSync(TESTS_DIR, { withFileTypes: true })
    .filter((d) => d.isFile() && /^tier[1-4]_.*\.test\.mjs$/.test(d.name))
    .map((d) => d.name)
    .sort();

  return entries
    .filter((name) => tier === 'all' || name.startsWith(`tier${tier}_`))
    .map((name) => {
      const match = name.match(/^tier([1-4])_/);
      return {
        tier: Number(match[1]),
        name,
        relPath: `tests_e2e/${name}`,
        absPath: path.join(TESTS_DIR, name),
      };
    });
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function parseTapOutput(stdout) {
  const lines = stdout.split(/\r?\n/);
  const tests = [];
  let summaryTests = null;
  let summaryPass = null;
  let summaryFail = null;
  let summarySkipped = null;
  let summaryCancelled = null;
  let summaryDurationMs = null;
  let sawInitialEmptyPlan = false;
  let sawTestOutcome = false;

  for (const line of lines) {
    if (!sawTestOutcome && /^1\.\.0\s*$/.test(line)) {
      sawInitialEmptyPlan = true;
      continue;
    }
    const okMatch = line.match(/^(ok|not ok)\s+\d+\s+-\s+(.*)$/);
    if (okMatch) {
      sawTestOutcome = true;
      const passed = okMatch[1] === 'ok';
      const rest = okMatch[2];
      const isSkipped = /\s+#\s+SKIP\b/i.test(rest);
      const name = rest.replace(/\s+#\s+(SKIP|TODO)\b.*$/i, '').trim();
      tests.push({
        name,
        status: isSkipped ? 'skipped' : (passed ? 'pass' : 'fail'),
      });
      continue;
    }
    const statMatch = line.match(/^#\s+(tests|pass|fail|cancelled|skipped|duration_ms)\s+([0-9.]+)\s*$/);
    if (statMatch) {
      const val = Number(statMatch[2]);
      if (statMatch[1] === 'tests') summaryTests = val;
      else if (statMatch[1] === 'pass') summaryPass = val;
      else if (statMatch[1] === 'fail') summaryFail = val;
      else if (statMatch[1] === 'cancelled') summaryCancelled = val;
      else if (statMatch[1] === 'skipped') summarySkipped = val;
      else if (statMatch[1] === 'duration_ms') summaryDurationMs = val;
    }
  }

  const countedPass = tests.filter((t) => t.status === 'pass').length;
  const countedFail = tests.filter((t) => t.status === 'fail').length;
  const countedSkipped = tests.filter((t) => t.status === 'skipped').length;
  const computedFail = Math.max(countedFail, summaryFail ?? 0) + (summaryCancelled ?? 0);

  if (sawInitialEmptyPlan && computedFail === 0 && tests.length <= 1) {
    return {
      total: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      durationMs: summaryDurationMs,
      tests: [],
      emptyPlan: true,
    };
  }

  return {
    total: summaryTests ?? tests.length,
    passed: summaryPass ?? countedPass,
    failed: computedFail,
    skipped: summarySkipped ?? countedSkipped,
    durationMs: summaryDurationMs,
    tests,
    emptyPlan: false,
  };
}

let activeChild = null;
let interrupted = false;
let interruptedSignal = null;

function installSignalTraps() {
  const forward = (signal) => {
    interrupted = true;
    interruptedSignal = signal;
    if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
      try {
        activeChild.kill(signal);
      } catch {
        // Ignore.
      }
      setTimeout(() => {
        try {
          if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
            activeChild.kill('SIGKILL');
          }
        } catch {
          // Ignore.
        }
        process.exit(signal === 'SIGINT' ? 130 : 143);
      }, 1_500).unref();
    } else {
      process.exit(signal === 'SIGINT' ? 130 : 143);
    }
  };
  process.once('SIGINT', () => forward('SIGINT'));
  process.once('SIGTERM', () => forward('SIGTERM'));
}

function runTestFile(file, filter) {
  return new Promise((resolve) => {
    const args = ['--test', '--test-reporter=tap'];
    if (filter !== '') {
      args.push(`--test-name-pattern=${escapeRegExp(filter)}`);
    }
    args.push(file.absPath);

    const startedAt = Date.now();
    const child = spawn(process.execPath, args, {
      cwd: path.resolve(TESTS_DIR, '..'),
      env: process.env,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    activeChild = child;

    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    child.on('close', (code, signal) => {
      activeChild = null;
      const wallMs = Date.now() - startedAt;
      const parsed = parseTapOutput(stdout);
      const exitCode = typeof code === 'number' ? code : 1;
      const crashedEmpty = exitCode !== 0 && parsed.total === 0 && parsed.failed === 0;
      const failedCount = crashedEmpty ? 1 : parsed.failed;
      const ok = exitCode === 0 && failedCount === 0 && signal === null;
      const failures = crashedEmpty
        ? [stderr.trim() || `Process exited with code ${exitCode}${signal ? ` (${signal})` : ''}`]
        : parsed.tests.filter((t) => t.status === 'fail').map((t) => t.name);
      resolve({
        tier: file.tier,
        file: file.relPath,
        ok,
        exitCode,
        signal: signal || null,
        total: parsed.total,
        passed: parsed.passed,
        failed: failedCount,
        skipped: parsed.skipped,
        emptyPlan: parsed.emptyPlan,
        durationMs: Math.round(parsed.durationMs ?? wallMs),
        failures,
        rawTap: stdout,
        stderr: stderr.trim(),
      });
    });

    child.on('error', (err) => {
      activeChild = null;
      resolve({
        tier: file.tier,
        file: file.relPath,
        ok: false,
        exitCode: -1,
        signal: null,
        total: 0,
        passed: 0,
        failed: 1,
        skipped: 0,
        emptyPlan: false,
        durationMs: Date.now() - startedAt,
        failures: [err.message],
        rawTap: '',
        stderr: err.message,
      });
    });
  });
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printHelp();
    return;
  }

  installSignalTraps();

  const files = discoverTestFiles(opts.tier);
  if (files.length === 0) {
    const msg = `No E2E test files found for --tier ${opts.tier} under ${TESTS_DIR}`;
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: msg, tier: opts.tier, filter: opts.filter }, null, 2)}\n`);
    } else {
      process.stderr.write(`${msg}\n`);
    }
    process.exitCode = 1;
    return;
  }

  const startedAt = Date.now();
  const fileResults = [];

  for (const file of files) {
    if (interrupted) break;
    if (!opts.json) {
      process.stdout.write(`\n=== Running ${file.relPath} (Tier ${file.tier}) ===\n`);
    }
    const res = await runTestFile(file, opts.filter);
    fileResults.push(res);
    if (!opts.json) {
      process.stdout.write(res.rawTap);
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      process.stdout.write(
        `--- ${file.relPath}: total=${res.total} pass=${res.passed} fail=${res.failed} skip=${res.skipped} (${res.durationMs}ms) ---\n`,
      );
    }
  }

  const byTier = {};
  for (const r of fileResults) {
    const key = String(r.tier);
    if (!byTier[key]) {
      byTier[key] = { files: 0, total: 0, passed: 0, failed: 0, skipped: 0, durationMs: 0 };
    }
    byTier[key].files += 1;
    byTier[key].total += r.total;
    byTier[key].passed += r.passed;
    byTier[key].failed += r.failed;
    byTier[key].skipped += r.skipped;
    byTier[key].durationMs += r.durationMs;
  }

  const totals = {
    files: fileResults.length,
    total: fileResults.reduce((acc, r) => acc + r.total, 0),
    passed: fileResults.reduce((acc, r) => acc + r.passed, 0),
    failed: fileResults.reduce((acc, r) => acc + r.failed, 0),
    skipped: fileResults.reduce((acc, r) => acc + r.skipped, 0),
    durationMs: Date.now() - startedAt,
  };

  const zeroFilterMatch = opts.filter !== '' && totals.total === 0;
  const zeroTestsExecuted = totals.total === 0;
  const overallOk = !interrupted
    && fileResults.length > 0
    && fileResults.every((r) => r.ok)
    && totals.failed === 0
    && !zeroFilterMatch
    && !zeroTestsExecuted;

  let errorMsg = null;
  if (interrupted) {
    errorMsg = `Test run interrupted by ${interruptedSignal || 'signal'}`;
  } else if (zeroFilterMatch) {
    errorMsg = `No E2E tests matched --filter '${opts.filter}'`;
  } else if (zeroTestsExecuted) {
    errorMsg = 'No E2E tests were executed (total=0)';
  }

  if (opts.json) {
    const report = {
      ok: overallOk,
      interrupted: Boolean(interrupted),
      ...(interrupted ? { interruptedSignal: interruptedSignal || null } : {}),
      ...(errorMsg ? { error: errorMsg } : {}),
      tier: opts.tier,
      filter: opts.filter || null,
      totals,
      byTier,
      files: fileResults.map(({ rawTap: _rawTap, ...rest }) => rest),
    };
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write('\n==================== E2E SUMMARY ====================\n');
    for (const [tierNum, tStats] of Object.entries(byTier).sort()) {
      process.stdout.write(
        `Tier ${tierNum}: files=${tStats.files} total=${tStats.total} pass=${tStats.passed} fail=${tStats.failed} skip=${tStats.skipped} (${tStats.durationMs}ms)\n`,
      );
    }
    process.stdout.write(
      `OVERALL: ok=${overallOk} files=${totals.files} total=${totals.total} pass=${totals.passed} fail=${totals.failed} skip=${totals.skipped} (${totals.durationMs}ms)\n`,
    );
    if (errorMsg) {
      process.stderr.write(`Error: ${errorMsg}\n`);
    }
  }

  process.exitCode = interrupted
    ? (interruptedSignal === 'SIGINT' ? 130 : 143)
    : (overallOk ? 0 : 1);
}

main().catch((err) => {
  process.stderr.write(`Fatal runner error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
  process.exitCode = 1;
});
