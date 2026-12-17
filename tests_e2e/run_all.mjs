#!/usr/bin/env node
// Unified opaque-box E2E test runner for PeerPact (`tests_e2e/`).
// Supports: --tier <1|2|3|4|all>, --filter <substr>, --json, --help.

import { spawn, spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const VALID_TIERS = new Set(['1', '2', '3', '4', 'all']);
const EXPECTED_TEST_FILES = Object.freeze([
  'tier1_backend_graph.test.mjs',
  'tier1_plugin_ui_install.test.mjs',
  'tier2_backend_graph.test.mjs',
  'tier2_plugin_ui_install.test.mjs',
  'tier2_tunnel_connect_graph_update.test.mjs',
  'tier3_pairwise.test.mjs',
  'tier4_workflows.test.mjs',
]);
const DEFAULT_FILE_TIMEOUT_MS = 180_000;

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

function resolveFileTimeoutMs(raw) {
  if (raw === undefined || raw === '') return DEFAULT_FILE_TIMEOUT_MS;
  const timeoutMs = Number(raw);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error('PEERPACT_E2E_FILE_TIMEOUT_MS must be a positive integer');
  }
  return timeoutMs;
}

function discoverTestFiles(tier) {
  const discovered = readdirSync(TESTS_DIR, { withFileTypes: true })
    .filter((d) => d.isFile() && /^tier[1-4]_.*\.test\.mjs$/.test(d.name))
    .map((d) => d.name)
    .filter((name) => tier === 'all' || name.startsWith(`tier${tier}_`));
  const expected = EXPECTED_TEST_FILES
    .filter((name) => tier === 'all' || name.startsWith(`tier${tier}_`));
  const missing = expected.filter((name) => !discovered.includes(name));
  const unexpected = discovered.filter((name) => !expected.includes(name));
  if (missing.length > 0 || unexpected.length > 0) {
    const details = [
      missing.length > 0 ? `missing: ${missing.join(', ')}` : '',
      unexpected.length > 0 ? `unexpected: ${unexpected.join(', ')}` : '',
    ].filter(Boolean).join('; ');
    throw new Error(`E2E test discovery mismatch for --tier ${tier}: ${details}`);
  }

  return expected.map((name) => ({
    tier: Number(name.match(/^tier([1-4])_/)[1]),
    name,
    relPath: `tests_e2e/${name}`,
    absPath: path.join(TESTS_DIR, name),
  }));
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

function killChildTree(child, signal) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return null;
  if (process.platform === 'win32') {
    const args = signal === 'SIGKILL' ? ['/T', '/F', '/PID'] : ['/T', '/PID'];
    const result = spawnSync('taskkill', [...args, String(child.pid)], {
      shell: false,
      stdio: 'ignore',
      windowsHide: true,
      timeout: 5_000,
      killSignal: 'SIGKILL',
    });
    if (result.error) return result.error;
    if (result.status === 0 || result.status === 128) return null;
    return new Error(`taskkill exited ${result.status}`);
  }
  try {
    process.kill(-child.pid, signal);
    return null;
  } catch (err) {
    // ESRCH means the detached process group no longer exists.
    if (err && typeof err === 'object' && err.code === 'ESRCH') return null;
    return err;
  }
}

function installSignalTraps() {
  const forward = (signal) => {
    interrupted = true;
    interruptedSignal = signal;
    if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
      try {
        killChildTree(activeChild, signal);
      } catch {
        // Ignore.
      }
      setTimeout(() => {
        try {
          if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
            killChildTree(activeChild, 'SIGKILL');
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

function runTestFile(file, filter, timeoutMs) {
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
      detached: true,
    });
    activeChild = child;

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let terminationFailed = false;
    let terminationError = null;
    let settled = false;
    let timeoutTimer = null;
    let killTimer = null;
    let closeTimer = null;
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    const makeResult = (code, signal, spawnError = null) => {
      const wallMs = Date.now() - startedAt;
      const parsed = parseTapOutput(stdout);
      const exitCode = typeof code === 'number' ? code : 1;
      const crashedEmpty = exitCode !== 0 && parsed.total === 0 && parsed.failed === 0;
      const onlyOutcome = parsed.tests.length === 1 ? parsed.tests[0] : null;
      const wrapperOnly = !parsed.emptyPlan
        && parsed.total === 1
        && parsed.passed === 1
        && parsed.failed === 0
        && onlyOutcome?.status === 'pass'
        && /[\\/]/.test(onlyOutcome.name)
        && onlyOutcome.name.endsWith(file.name);
      const emptyPlan = parsed.emptyPlan || wrapperOnly;
      let failedCount = crashedEmpty ? 1 : parsed.failed;
      let failures = crashedEmpty
        ? [stderr.trim() || `Process exited with code ${exitCode}${signal ? ` (${signal})` : ''}`]
        : parsed.tests.filter((t) => t.status === 'fail').map((t) => t.name);
      if (spawnError) failures.push(spawnError);
      let ok = exitCode === 0 && failedCount === 0 && signal === null;
      if (timedOut) {
        ok = false;
        failures = [`File exceeded ${timeoutMs} ms; sent TERM then KILL to its process group`, ...failures];
      }
      if (terminationFailed) {
        ok = false;
        failures = [terminationError || 'Process-tree termination failed', ...failures];
      }
      if (timedOut || terminationFailed) failedCount = Math.max(1, failedCount);
      return {
        tier: file.tier,
        file: file.relPath,
        ok,
        exitCode,
        signal: signal || null,
        timedOut,
        terminationFailed,
        terminationError,
        total: parsed.total,
        passed: parsed.passed,
        failed: failedCount,
        skipped: parsed.skipped,
        emptyPlan,
        durationMs: Math.round(timedOut || terminationFailed ? wallMs : (parsed.durationMs ?? wallMs)),
        failures,
        rawTap: stdout,
        stderr: [stderr.trim(), spawnError].filter(Boolean).join('\n'),
      };
    };

    const finish = (code, signal, spawnError = null) => {
      if (settled) return;
      settled = true;
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (killTimer) clearTimeout(killTimer);
      if (closeTimer) clearTimeout(closeTimer);
      if (activeChild === child) activeChild = null;
      if (terminationFailed) {
        child.stdout.destroy();
        child.stderr.destroy();
        child.unref();
      }
      resolve(makeResult(code, signal, spawnError));
    };

    const failTermination = (error) => {
      if (settled || terminationFailed) return;
      terminationFailed = true;
      terminationError = error instanceof Error ? error.message : String(error);
      finish(-1, null, terminationError);
    };

    const requestKill = (signal) => {
      if (settled) return;
      const error = killChildTree(child, signal);
      if (error) {
        failTermination(error);
        return;
      }
      if (signal === 'SIGKILL') {
        closeTimer = setTimeout(() => {
          failTermination(new Error(`Process group did not close after ${signal}; aborting remaining files`));
        }, 5_000);
      }
    };

    child.on('close', (code, signal) => finish(code, signal));
    child.on('error', (err) => finish(-1, null, err.message));

    timeoutTimer = setTimeout(() => {
      if (settled) return;
      timedOut = true;
      const error = killChildTree(child, 'SIGTERM');
      if (error) {
        failTermination(error);
        return;
      }
      killTimer = setTimeout(() => requestKill('SIGKILL'), 1_500);
    }, timeoutMs);
  });
}

async function main() {
  let opts;
  let fileTimeoutMs;
  try {
    opts = parseCliArgs(process.argv.slice(2));
    fileTimeoutMs = resolveFileTimeoutMs(process.env.PEERPACT_E2E_FILE_TIMEOUT_MS);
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
  let terminationFailure = null;

  for (const file of files) {
    if (interrupted) break;
    if (!opts.json) {
      process.stdout.write(`\n=== Running ${file.relPath} (Tier ${file.tier}) ===\n`);
    }
    const res = await runTestFile(file, opts.filter, fileTimeoutMs);
    const noExecutedTests = res.total === 0 || res.passed === 0 || res.emptyPlan;
    if (opts.filter === '' && noExecutedTests) {
      res.ok = false;
      res.gateError = 'Unfiltered file executed no tests';
      res.failures = [...res.failures, res.gateError];
    }
    fileResults.push(res);
    if (!opts.json) {
      process.stdout.write(res.rawTap);
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      if (res.timedOut || res.gateError) {
        for (const failure of res.failures) process.stdout.write(`FAIL: ${failure}\n`);
      }
      process.stdout.write(
        `--- ${file.relPath}: total=${res.total} pass=${res.passed} fail=${res.failed} skip=${res.skipped} (${res.durationMs}ms) ---\n`,
      );
    }
    if (res.terminationFailed) {
      terminationFailure = `${res.file}: ${res.terminationError || 'process-tree termination failed'}`;
      break;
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
  const zeroTestsExecuted = totals.passed === 0;
  const zeroExecutionFiles = opts.filter === ''
    ? fileResults.filter((r) => r.total === 0 || r.passed === 0 || r.emptyPlan)
    : [];
  const overallOk = !interrupted
    && !terminationFailure
    && fileResults.length > 0
    && fileResults.every((r) => r.ok)
    && totals.failed === 0
    && !zeroFilterMatch
    && !zeroTestsExecuted
    && zeroExecutionFiles.length === 0;

  let errorMsg = null;
  if (interrupted) {
    errorMsg = `Test run interrupted by ${interruptedSignal || 'signal'}`;
  } else if (terminationFailure) {
    errorMsg = `Process-tree cleanup failed: ${terminationFailure}`;
  } else if (zeroFilterMatch) {
    errorMsg = `No E2E tests matched --filter '${opts.filter}'`;
  } else if (zeroTestsExecuted) {
    errorMsg = 'No E2E tests were executed (pass=0)';
  } else if (zeroExecutionFiles.length > 0) {
    errorMsg = `Files executed no tests: ${zeroExecutionFiles.map((r) => r.file).join(', ')}`;
  }

  if (opts.json) {
    const report = {
      ok: overallOk,
      interrupted: Boolean(interrupted),
      ...(interrupted ? { interruptedSignal: interruptedSignal || null } : {}),
      ...(errorMsg ? { error: errorMsg } : {}),
      ...(zeroExecutionFiles.length > 0 ? { emptyFiles: zeroExecutionFiles.map((r) => r.file) } : {}),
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
