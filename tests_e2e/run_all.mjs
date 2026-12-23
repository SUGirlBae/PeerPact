#!/usr/bin/env node
// Unified opaque-box E2E test runner for PeerPact (`tests_e2e/`).
// Supports: --tier <1|2|3|4|all>, --filter <substr>, --json, --help.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  discoverTests,
  evaluateRun,
  formatRunReport,
  parseTap,
} from './lib/tap-gates.mjs';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TESTS_DIR, '..');
const VALID_TIERS = new Set(['1', '2', '3', '4', 'all']);
const DEFAULT_FILE_TIMEOUT_MS = 180_000;
const EXPECTED_MANIFEST = JSON.parse(readFileSync(path.join(TESTS_DIR, 'expected-manifest.json'), 'utf8'));
const QUARANTINE = JSON.parse(readFileSync(path.join(TESTS_DIR, 'quarantine.json'), 'utf8'));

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

function resolveCodeSha() {
  const configured = process.env.CODE_SHA?.trim();
  if (configured) {
    if (!/^[0-9a-f]{40,64}$/i.test(configured)) throw new Error('CODE_SHA must be a full hexadecimal commit SHA');
    return configured.toLowerCase();
  }
  const result = spawnSync('git', ['rev-parse', 'HEAD'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    timeout: 5_000,
  });
  const codeSha = result.stdout?.trim().toLowerCase();
  if (result.error || result.status !== 0 || !/^[0-9a-f]{40}$/.test(codeSha || '')) {
    throw new Error(`Unable to resolve CODE_SHA from git: ${result.error?.message || result.stderr?.trim() || `exit ${result.status}`}`);
  }
  return codeSha;
}

function nodeBinaryProvenance() {
  return {
    name: 'node',
    path: process.execPath,
    version: process.version,
    sha256: createHash('sha256').update(readFileSync(process.execPath)).digest('hex'),
  };
}

function selectTestFiles(tier, filter) {
  const discovery = discoverTests(TESTS_DIR, { filter });
  const expectedNames = EXPECTED_MANIFEST.suites.map((suite) => path.basename(suite.file)).sort();
  const discoveredNames = discovery.suites.map((suite) => suite.name).sort();
  const missing = expectedNames.filter((name) => !discoveredNames.includes(name));
  const unexpected = discoveredNames.filter((name) => !expectedNames.includes(name));
  if (missing.length > 0 || unexpected.length > 0) {
    const details = [
      missing.length > 0 ? `missing: ${missing.join(', ')}` : '',
      unexpected.length > 0 ? `unexpected: ${unexpected.join(', ')}` : '',
    ].filter(Boolean).join('; ');
    throw new Error(`E2E test discovery mismatch: ${details}`);
  }
  const suites = discovery.suites.filter((suite) => (
    (tier === 'all' || suite.tier === Number(tier)) && (filter === '' || suite.testIds.length > 0)
  ));
  return {
    suites,
    selectedIds: suites.flatMap((suite) => suite.testIds).sort(),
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
        // The child close event still produces a failed unified report.
      }
      setTimeout(() => {
        try {
          if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
            killChildTree(activeChild, 'SIGKILL');
          }
        } catch {
          // Exit remains fail-closed even when cleanup itself fails.
        }
        process.exit(1);
      }, 1_500).unref();
    }
  };
  process.once('SIGINT', () => forward('SIGINT'));
  process.once('SIGTERM', () => forward('SIGTERM'));
}

function runTestFile(file, filter, timeoutMs) {
  return new Promise((resolve) => {
    const args = ['--test', '--test-reporter=tap'];
    if (filter !== '') {
      const escaped = filter.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      args.push(`--test-name-pattern=${escaped}`);
    }
    args.push(file.absPath);

    const startedAt = Date.now();
    const child = spawn(process.execPath, args, {
      cwd: REPO_ROOT,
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
      const wallMs = Date.now() - startedAt;
      const parsed = parseTap(stdout);
      resolve({
        tier: file.tier,
        file: file.relPath,
        exitCode: typeof code === 'number' ? code : 1,
        signal: signal || null,
        timedOut,
        terminationFailed,
        terminationError,
        spawnError,
        durationMs: Math.round(timedOut || terminationFailed ? wallMs : (parsed.totals.durationMs ?? wallMs)),
        parsed,
        rawTap: stdout,
        stderr: [stderr.trim(), spawnError].filter(Boolean).join('\n'),
      });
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

function reportSuites(fileResults) {
  return fileResults.map(({ rawTap: _rawTap, ...suite }) => suite);
}

function printHumanReport(report) {
  process.stdout.write('\n==================== E2E SUMMARY ====================\n');
  process.stdout.write(`CODE_SHA: ${report.codeSha}\n`);
  process.stdout.write(`NODE: ${report.binaryProvenance.path} sha256=${report.binaryProvenance.sha256}\n`);
  for (const suite of report.suites) {
    const stats = suite.parsed.totals;
    process.stdout.write(
      `--- ${suite.file}: total=${stats.total} pass=${stats.passed} fail=${stats.failed} skip=${stats.skipped} cancelled=${stats.cancelled} todo=${stats.todo} (${suite.durationMs}ms) ---\n`,
    );
  }
  const totals = report.evaluation.totals;
  process.stdout.write(
    `OVERALL: ok=${report.ok} files=${totals.files} total=${totals.total} pass=${totals.passed} fail=${totals.failed} skip=${totals.skipped} cancelled=${totals.cancelled} todo=${totals.todo} (${totals.durationMs}ms)\n`,
  );
  if (report.evaluation.failureReasons.length > 0) {
    process.stdout.write(`GATES: ${report.evaluation.failureReasons.join(', ')}\n`);
  }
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
  const selection = selectTestFiles(opts.tier, opts.filter);
  const fileResults = [];
  let terminationFailure = null;

  for (const file of selection.suites) {
    if (interrupted) break;
    if (!opts.json) process.stdout.write(`\n=== Running ${file.relPath} (Tier ${file.tier}) ===\n`);
    const result = await runTestFile(file, opts.filter, fileTimeoutMs);
    fileResults.push(result);
    if (!opts.json) {
      process.stdout.write(result.rawTap);
      if (result.stderr) process.stderr.write(`${result.stderr}\n`);
      if (result.timedOut || result.terminationFailed) {
        process.stdout.write(`FAIL: ${result.terminationError || `File exceeded ${fileTimeoutMs} ms`}\n`);
      }
    }
    if (result.terminationFailed) {
      terminationFailure = `${result.file}: ${result.terminationError || 'process-tree termination failed'}`;
      break;
    }
  }

  const cleanupError = terminationFailure || (interrupted
    ? `Test run interrupted by ${interruptedSignal || 'signal'}`
    : null);
  const evaluation = evaluateRun({
    suiteResults: fileResults,
    expectedManifest: EXPECTED_MANIFEST,
    quarantine: QUARANTINE,
    filtered: opts.filter !== '' || opts.tier !== 'all',
    cleanupError,
    staleReport: false,
    nowIso: new Date().toISOString(),
  });
  const report = formatRunReport({
    codeSha: resolveCodeSha(),
    binaryProvenance: nodeBinaryProvenance(),
    command: process.argv.map(String),
    envSummary: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      tier: opts.tier,
      filter: opts.filter || null,
      fileTimeoutMs,
    },
    selectedIds: selection.selectedIds,
    evaluation,
    suites: reportSuites(fileResults),
  });

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    printHumanReport(report);
  }
  process.exitCode = report.ok ? 0 : 1;
}

main().catch((err) => {
  process.stderr.write(`Fatal runner error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
  process.exitCode = 1;
});
