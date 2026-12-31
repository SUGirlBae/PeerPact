import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { verifyReleaseTrust } from './lib/release-trust.mjs';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPTS_DIR, '..', '..');
const RELEASE_WORKFLOW_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'release.yml');

const EXPECTED_ASSETS = [
  'peerpact-darwin-arm64.tar.gz',
  'peerpact-darwin-x86_64.tar.gz',
  'peerpact-linux-aarch64.tar.gz',
  'peerpact-linux-x86_64.tar.gz',
  'peerpact-windows-x86_64.zip',
  'peerpact-plugin.tar.gz',
  'get.sh',
  'get.ps1',
];

function stripInlineComment(raw) {
  let quote = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote === "'") {
      if (ch === "'" && raw[i + 1] === "'") {
        i += 1;
      } else if (ch === "'") {
        quote = null;
      }
    } else if (quote === '"') {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        quote = null;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

function splitTopLevel(str, delimiter) {
  const parts = [];
  let current = '';
  let quote = null;
  let depth = 0;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (quote === "'") {
      current += ch;
      if (ch === "'" && str[i + 1] === "'") {
        current += str[i + 1];
        i += 1;
      } else if (ch === "'") {
        quote = null;
      }
    } else if (quote === '"') {
      current += ch;
      if (ch === '\\' && i + 1 < str.length) {
        current += str[i + 1];
        i += 1;
      } else if (ch === '"') {
        quote = null;
      }
    } else {
      if (ch === "'" || ch === '"') {
        quote = ch;
      } else if (ch === '[' || ch === '{') {
        depth += 1;
      } else if (ch === ']' || ch === '}') {
        depth -= 1;
      } else if (ch === delimiter && depth === 0) {
        parts.push(current.trim());
        current = '';
        continue;
      }
      current += ch;
    }
  }
  if (current.trim() !== '') parts.push(current.trim());
  return parts;
}

function findMappingColon(text) {
  let quote = null;
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'" && text[i + 1] === "'") {
        i += 1;
      } else if (ch === "'") {
        quote = null;
      }
    } else if (quote === '"') {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        quote = null;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '[' || ch === '{') {
      depth += 1;
    } else if (ch === ']' || ch === '}') {
      depth -= 1;
    } else if (ch === ':' && depth === 0 && (i + 1 === text.length || /\s/.test(text[i + 1]))) {
      return i;
    }
  }
  return -1;
}

function parseScalar(raw) {
  const value = raw.trim();
  if (value === '' || value === 'null' || value === '~') return null;
  if (value === 'true') return true;
  if (value === 'false') return false;
  if (/^-?(?:0|[1-9][0-9]*)$/.test(value)) return Number(value);
  if (value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1).replace(/''/g, "'");
  }
  if (value.startsWith('"') && value.endsWith('"')) {
    return JSON.parse(value);
  }
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1).trim();
    if (inner === '') return [];
    return splitTopLevel(inner, ',').map((item) => parseScalar(item));
  }
  if (value.startsWith('{') && value.endsWith('}')) {
    const inner = value.slice(1, -1).trim();
    if (inner === '') return {};
    const obj = {};
    for (const pair of splitTopLevel(inner, ',')) {
      const idx = findMappingColon(pair);
      assert.notEqual(idx, -1, `Invalid flow mapping entry: ${pair}`);
      const key = String(parseScalar(pair.slice(0, idx)));
      obj[key] = parseScalar(pair.slice(idx + 1));
    }
    return obj;
  }
  return value;
}

// Strict zero-dependency YAML subset parser for GitHub Actions workflows.
function parseWorkflowYaml(source) {
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  let cursor = 0;

  function peekContent() {
    while (cursor < lines.length) {
      const raw = lines[cursor];
      const match = /^( *)/.exec(raw);
      if (raw.includes('\t') && raw.slice(0, raw.search(/\S|$/g)).includes('\t')) {
        throw new Error(`Tab indentation is invalid YAML at line ${cursor + 1}`);
      }
      const trimmed = stripInlineComment(raw.slice(match[1].length));
      if (trimmed === '') {
        cursor += 1;
        continue;
      }
      return { indent: match[1].length, text: trimmed, lineNo: cursor + 1 };
    }
    return null;
  }

  function parseBlockScalar(parentIndent, chomp) {
    const blockLines = [];
    let blockIndent = null;
    while (cursor < lines.length) {
      const raw = lines[cursor];
      if (raw.trim() === '') {
        blockLines.push('');
        cursor += 1;
        continue;
      }
      const indent = raw.match(/^( *)/)[1].length;
      if (blockIndent === null) {
        if (indent <= parentIndent) break;
        blockIndent = indent;
      } else if (indent < blockIndent) {
        break;
      }
      blockLines.push(raw.slice(blockIndent));
      cursor += 1;
    }
    if (chomp === '-') {
      while (blockLines.length > 0 && blockLines[blockLines.length - 1] === '') blockLines.pop();
      return blockLines.join('\n');
    }
    if (chomp === '+') {
      return `${blockLines.join('\n')}\n`;
    }
    while (blockLines.length > 0 && blockLines[blockLines.length - 1] === '') blockLines.pop();
    return blockLines.length > 0 ? `${blockLines.join('\n')}\n` : '';
  }

  function parseMapping(minIndent, initial = {}) {
    const obj = initial;
    while (true) {
      const next = peekContent();
      if (!next || next.indent < minIndent) break;
      if (next.indent > minIndent) {
        throw new Error(`Unexpected indentation at line ${next.lineNo}: ${next.text}`);
      }
      if (next.text.startsWith('- ') || next.text === '-') break;
      const idx = findMappingColon(next.text);
      if (idx === -1) {
        throw new Error(`Expected mapping key: value at line ${next.lineNo}: ${next.text}`);
      }
      const key = String(parseScalar(next.text.slice(0, idx)));
      const rest = next.text.slice(idx + 1).trim();
      cursor += 1;
      if (rest === '|' || rest === '|-' || rest === '|+') {
        obj[key] = parseBlockScalar(next.indent, rest.slice(1));
      } else if (rest === '') {
        const child = peekContent();
        if (!child || child.indent <= next.indent) {
          obj[key] = null;
        } else if (child.text.startsWith('- ') || child.text === '-') {
          obj[key] = parseSequence(child.indent);
        } else {
          obj[key] = parseMapping(child.indent);
        }
      } else {
        obj[key] = parseScalar(rest);
      }
    }
    return obj;
  }

  function parseSequence(minIndent) {
    const arr = [];
    while (true) {
      const next = peekContent();
      if (!next || next.indent < minIndent) break;
      if (next.indent > minIndent) {
        throw new Error(`Unexpected sequence indentation at line ${next.lineNo}: ${next.text}`);
      }
      if (!(next.text.startsWith('- ') || next.text === '-')) break;
      const afterDash = next.text === '-' ? '' : next.text.slice(2).trim();
      cursor += 1;
      if (afterDash === '') {
        const child = peekContent();
        if (!child || child.indent <= next.indent) {
          arr.push(null);
        } else if (child.text.startsWith('- ') || child.text === '-') {
          arr.push(parseSequence(child.indent));
        } else {
          arr.push(parseMapping(child.indent));
        }
      } else if (afterDash === '|' || afterDash === '|-' || afterDash === '|+') {
        arr.push(parseBlockScalar(next.indent, afterDash.slice(1)));
      } else {
        const colonIdx = findMappingColon(afterDash);
        if (colonIdx !== -1 && !afterDash.startsWith('{') && !afterDash.startsWith('[')) {
          const itemIndent = next.indent + 2;
          const key = String(parseScalar(afterDash.slice(0, colonIdx)));
          const rest = afterDash.slice(colonIdx + 1).trim();
          const item = {};
          if (rest === '|' || rest === '|-' || rest === '|+') {
            item[key] = parseBlockScalar(itemIndent, rest.slice(1));
          } else if (rest === '') {
            const child = peekContent();
            if (!child || child.indent <= next.indent) {
              item[key] = null;
            } else if (child.text.startsWith('- ') || child.text === '-') {
              item[key] = parseSequence(child.indent);
            } else {
              item[key] = parseMapping(child.indent);
            }
          } else {
            item[key] = parseScalar(rest);
          }
          arr.push(parseMapping(itemIndent, item));
        } else {
          arr.push(parseScalar(afterDash));
        }
      }
    }
    return arr;
  }

  const first = peekContent();
  assert.ok(first, 'Workflow YAML must not be empty');
  const doc = parseMapping(first.indent);
  assert.equal(peekContent(), null, 'Unexpected trailing YAML content');
  return doc;
}

function loadWorkflow() {
  const raw = fs.readFileSync(RELEASE_WORKFLOW_PATH, 'utf8');
  return { raw, workflow: parseWorkflowYaml(raw) };
}

function signReleaseFixture({ repo, tag, privateKey, assets }) {
  const lines = [];
  for (const name of EXPECTED_ASSETS) {
    const data = assets[name];
    const hash = createHash('sha256').update(data).digest('hex');
    lines.push(`${hash}  ${name}`);
  }
  const sumsText = `${lines.join('\n')}\n`;
  const sha256sumsSha256 = createHash('sha256').update(Buffer.from(sumsText, 'utf8')).digest('hex');
  const message = `peerpact-release-v1\nrepo=${repo}\ntag=${tag}\nsha256sums=${sha256sumsSha256}\n${sumsText}`;
  const envelope = {
    schemaVersion: 1,
    repo,
    tag,
    sha256sumsSha256,
    signature: sign(null, Buffer.from(message, 'utf8'), privateKey).toString('base64'),
  };
  return {
    sumsText,
    sigText: `${JSON.stringify(envelope, null, 2)}\n`,
    envelope,
  };
}

function makeFixtureAssets(seed = 'ok') {
  const assets = {};
  for (const name of EXPECTED_ASSETS) {
    assets[name] = Buffer.from(`fixture-asset:${seed}:${name}\n`, 'utf8');
  }
  return assets;
}

function extractNodeHeredoc(script) {
  const match = /node --input-type=module <<'NODE'\n([\s\S]*?)\nNODE(?:\n|$)/.exec(script);
  assert.ok(match, 'Expected Node ESM heredoc in Verify release artifacts step');
  return match[1];
}

test('release.yml locks immutable commit_sha and enforces tag re-check plus Ed25519 verification', () => {
  const { raw, workflow } = loadWorkflow();
  assert.equal(raw.includes('refs/tags/${{ needs.metadata.outputs.tag }}'), false);
  assert.equal(raw.includes('ref: refs/tags/'), false);

  const jobs = workflow.jobs;
  assert.ok(jobs?.metadata && jobs?.build && jobs?.package && jobs?.publish);

  // metadata validates GITHUB_SHA and exports immutable commit_sha bound to tag (lightweight or annotated).
  assert.equal(jobs.metadata.outputs?.tag, '${{ steps.tag.outputs.tag }}');
  assert.equal(jobs.metadata.outputs?.commit_sha, '${{ steps.tag.outputs.commit_sha }}');
  const metaCheckouts = jobs.metadata.steps.filter((s) => typeof s.uses === 'string' && s.uses.startsWith('actions/checkout@'));
  assert.equal(metaCheckouts.length, 1);
  assert.equal(metaCheckouts[0].with?.ref, '${{ github.sha }}');
  assert.equal(metaCheckouts[0].with?.['persist-credentials'], false);

  const tagStep = jobs.metadata.steps.find((s) => s.id === 'tag');
  assert.ok(tagStep, 'metadata must have step id=tag');
  assert.equal(tagStep.run.includes('${{'), false, 'metadata tag step must read expressions through env');
  assert.match(tagStep.run, /\[ "\$GITHUB_REF_TYPE" = tag \]/);
  assert.match(tagStep.run, /\[\[ "\$COMMIT_SHA" =~ \^\[0-9a-f\]\{40\}\$ \]\]/);
  assert.match(tagStep.run, /git ls-remote --exit-code origin "refs\/tags\/\$TAG" "refs\/tags\/\$TAG\^\{\}"/);
  assert.match(tagStep.run, /refs\/tags\/\$TAG\^\{\}/);
  assert.match(tagStep.run, /RESOLVED_SHA="\$\{PEELED_SHA:-\$BARE_SHA\}"/);
  assert.match(tagStep.run, /commit_sha=%s\\n/);

  // build, package, and publish all depend on metadata and bind every checkout to commit_sha.
  for (const jobName of ['build', 'package', 'publish']) {
    const job = jobs[jobName];
    const needs = Array.isArray(job.needs) ? job.needs : [job.needs];
    assert.ok(needs.includes('metadata'), `${jobName} must depend on metadata`);
    const checkouts = job.steps.filter((s) => typeof s.uses === 'string' && s.uses.startsWith('actions/checkout@'));
    assert.ok(checkouts.length >= 1, `${jobName} must have at least one checkout step`);
    for (const checkout of checkouts) {
      assert.equal(
        checkout.with?.ref,
        '${{ needs.metadata.outputs.commit_sha }}',
        `${jobName} checkout must pin to needs.metadata.outputs.commit_sha`,
      );
      assert.equal(checkout.with?.['persist-credentials'], false);
    }
  }

  // package retains canonical peerpact-release-v1 envelope format.
  const signStep = jobs.package.steps.find((s) => s.name === 'Sign checksum envelope');
  assert.ok(signStep, 'package must keep Sign checksum envelope step');
  assert.match(signStep.run, /schemaVersion:\s*1/);
  assert.match(signStep.run, /peerpact-release-v1\\nrepo=\$\{envelope\.repo\}\\ntag=\$\{envelope\.tag\}\\nsha256sums=\$\{envelope\.sha256sumsSha256\}\\n\$\{sumsText\}/);
  assert.match(signStep.run, /PINNED_RELEASE_PUBLIC_KEY_PEM/);

  // publish step ordering: checkout -> tag TOCTOU re-check -> Ed25519 verify -> attest -> gh-release.
  const pubSteps = jobs.publish.steps;
  const checkoutIdx = pubSteps.findIndex((s) => typeof s.uses === 'string' && s.uses.startsWith('actions/checkout@'));
  const recheckIdx = pubSteps.findIndex((s) => s.name === 'Verify tag still points to immutable commit');
  const verifyIdx = pubSteps.findIndex((s) => s.name === 'Verify release artifacts');
  const attestIdx = pubSteps.findIndex((s) => typeof s.uses === 'string' && s.uses.startsWith('actions/attest-build-provenance@'));
  const releaseIdx = pubSteps.findIndex((s) => typeof s.uses === 'string' && s.uses.startsWith('softprops/action-gh-release@'));

  assert.ok(checkoutIdx >= 0 && recheckIdx > checkoutIdx, 'tag re-check must follow publish checkout');
  assert.ok(verifyIdx > recheckIdx, 'artifact verification must follow tag re-check');
  assert.ok(attestIdx > verifyIdx, 'attest-build-provenance must follow Ed25519 verification');
  assert.ok(releaseIdx > attestIdx, 'action-gh-release must follow attest-build-provenance');

  const recheckStep = pubSteps[recheckIdx];
  assert.equal(recheckStep.env?.TAG, '${{ needs.metadata.outputs.tag }}');
  assert.equal(recheckStep.env?.EXPECTED_COMMIT_SHA, '${{ needs.metadata.outputs.commit_sha }}');
  assert.equal(recheckStep.run.includes('${{'), false, 'publish re-check step must read expressions through env');
  assert.match(recheckStep.run, /git ls-remote --exit-code origin "refs\/tags\/\$TAG" "refs\/tags\/\$TAG\^\{\}"/);
  assert.match(recheckStep.run, /RESOLVED_SHA="\$\{PEELED_SHA:-\$BARE_SHA\}"/);
  assert.match(recheckStep.run, /HEAD_SHA="\$\(git rev-parse HEAD\)"/);

  const verifyStep = pubSteps[verifyIdx];
  assert.equal(verifyStep['working-directory'], 'release');
  assert.equal(verifyStep.env?.REPO, '${{ github.repository }}');
  assert.equal(verifyStep.env?.TAG, '${{ needs.metadata.outputs.tag }}');
  assert.equal(verifyStep.run.includes('${{'), false, 'Verify release artifacts must read expressions through env');
  const nodeScript = extractNodeHeredoc(verifyStep.run);
  assert.match(nodeScript, /import\s*\{\s*PINNED_RELEASE_PUBLIC_KEY_PEM,\s*verifyReleaseTrust\s*\}\s*from\s*'\.\.\/plugin\/scripts\/lib\/release-trust\.mjs'/);
  assert.match(nodeScript, /publicKeyPem:\s*PINNED_RELEASE_PUBLIC_KEY_PEM/);
  assert.match(nodeScript, /env:\s*\{\s*\}/);
  assert.match(nodeScript, /verifyReleaseTrust\(/);
  for (const assetName of EXPECTED_ASSETS) {
    assert.ok(nodeScript.includes(`'${assetName}'`), `Verify release artifacts must verify ${assetName}`);
  }
});

function resolvePosixBash() {
  if (process.platform !== 'win32') return 'bash';
  const candidates = [
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Git', 'bin', 'bash.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Git', 'bin', 'bash.exe'),
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Programs', 'Git', 'bin', 'bash.exe') : '',
  ].filter(Boolean);
  const whereRes = spawnSync('where.exe', ['bash'], { encoding: 'utf8', timeout: 5_000, stdio: ['ignore', 'pipe', 'ignore'] });
  if (whereRes.status === 0 && whereRes.stdout) {
    for (const line of whereRes.stdout.split(/\r?\n/)) {
      const candidate = line.trim();
      if (candidate && !/\\(?:system32|sysnative|windowsapps)\\bash\.exe$/i.test(candidate)) {
        candidates.push(candidate);
      }
    }
  }
  const seen = new Set();
  for (const candidate of candidates) {
    const key = candidate.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (!fs.existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ['-c', 'uname -s'], {
      env: process.env,
      encoding: 'utf8',
      timeout: 5_000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    if (probe.status === 0 && /^(MINGW|MSYS|CYGWIN)/i.test(probe.stdout.trim())) {
      return candidate;
    }
  }
  return null;
}

test('extracted metadata and publish tag-binding scripts handle lightweight, annotated, moved, and missing tags', (t) => {
  const bashPath = resolvePosixBash();
  if (!bashPath) {
    t.skip('Git Bash / POSIX bash not available on win32');
    return;
  }
  const { workflow } = loadWorkflow();
  const metadataScript = workflow.jobs.metadata.steps.find((s) => s.id === 'tag').run;
  const publishRecheckScript = workflow.jobs.publish.steps.find((s) => s.name === 'Verify tag still points to immutable commit').run;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-release-tag-guard-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const originDir = path.join(tmp, 'origin.git');
  const workDir = path.join(tmp, 'work');
  const ghOutput = path.join(tmp, 'github-output.txt');

  const git = (...args) => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '--bare', originDir);
  git('clone', originDir, workDir);
  git('-C', workDir, 'config', 'user.email', 'ci@example.test');
  git('-C', workDir, 'config', 'user.name', 'CI Test');

  fs.writeFileSync(path.join(workDir, 'file.txt'), 'commit-a\n');
  git('-C', workDir, 'add', 'file.txt');
  git('-C', workDir, 'commit', '-m', 'commit a');
  const commitA = git('-C', workDir, 'rev-parse', 'HEAD');

  fs.writeFileSync(path.join(workDir, 'file.txt'), 'commit-b\n');
  git('-C', workDir, 'add', 'file.txt');
  git('-C', workDir, 'commit', '-m', 'commit b');
  const commitB = git('-C', workDir, 'rev-parse', 'HEAD');

  // Lightweight tag on A, annotated tag on A.
  git('-C', workDir, 'tag', 'v0.2.0-light', commitA);
  git('-C', workDir, 'tag', '-a', 'v0.2.0-ann', commitA, '-m', 'annotated release');
  const annTagObj = git('-C', workDir, 'rev-parse', 'refs/tags/v0.2.0-ann');
  assert.notEqual(annTagObj, commitA);
  git('-C', workDir, 'push', 'origin', 'HEAD', 'refs/tags/v0.2.0-light', 'refs/tags/v0.2.0-ann');
  git('-C', workDir, 'checkout', '--detach', commitA);

  const runBash = (script, extraEnv) => spawnSync(bashPath, ['-c', script], {
    cwd: workDir,
    env: {
      ...process.env,
      HOME: tmp,
      GITHUB_OUTPUT: ghOutput,
      GH_TOKEN: '',
      INPUT_TAG: '',
      GITHUB_SERVER_URL: 'https://github.com',
      ...extraEnv,
    },
    encoding: 'utf8',
    timeout: 15_000,
  });

  // metadata accepts lightweight tag pointing to commitA.
  fs.writeFileSync(ghOutput, '');
  let res = runBash(metadataScript, {
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.2.0-light',
    GITHUB_SHA: commitA,
    INPUT_TAG: '',
  });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(fs.readFileSync(ghOutput, 'utf8'), `tag=v0.2.0-light\ncommit_sha=${commitA}\n`);

  // metadata accepts annotated tag whose peeled commit is commitA.
  fs.writeFileSync(ghOutput, '');
  res = runBash(metadataScript, {
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.2.0-ann',
    GITHUB_SHA: commitA,
    INPUT_TAG: 'v0.2.0-ann',
  });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(fs.readFileSync(ghOutput, 'utf8'), `tag=v0.2.0-ann\ncommit_sha=${commitA}\n`);

  // metadata rejects bad GITHUB_SHA and tag mismatch (including tag object SHA instead of peeled commit).
  res = runBash(metadataScript, {
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.2.0-light',
    GITHUB_SHA: commitA.slice(0, 12),
    INPUT_TAG: '',
  });
  assert.notEqual(res.status, 0);

  res = runBash(metadataScript, {
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.2.0-ann',
    GITHUB_SHA: annTagObj,
    INPUT_TAG: '',
  });
  assert.notEqual(res.status, 0);

  // publish re-check accepts both lightweight and annotated tags pointing to commitA.
  assert.equal(runBash(publishRecheckScript, { TAG: 'v0.2.0-light', EXPECTED_COMMIT_SHA: commitA }).status, 0);
  assert.equal(runBash(publishRecheckScript, { TAG: 'v0.2.0-ann', EXPECTED_COMMIT_SHA: commitA }).status, 0);

  // publish re-check blocks TOCTOU when lightweight or annotated tag moves to commitB.
  git('-C', workDir, 'tag', '-f', 'v0.2.0-light', commitB);
  git('-C', workDir, 'tag', '-fa', 'v0.2.0-ann', commitB, '-m', 'moved annotated');
  git('-C', workDir, 'push', '--force', 'origin', 'refs/tags/v0.2.0-light', 'refs/tags/v0.2.0-ann');

  const movedLight = runBash(publishRecheckScript, { TAG: 'v0.2.0-light', EXPECTED_COMMIT_SHA: commitA });
  assert.notEqual(movedLight.status, 0);
  assert.match(movedLight.stderr, /moved/);

  const movedAnn = runBash(publishRecheckScript, { TAG: 'v0.2.0-ann', EXPECTED_COMMIT_SHA: commitA });
  assert.notEqual(movedAnn.status, 0);
  assert.match(movedAnn.stderr, /moved/);

  // publish re-check blocks missing tag and HEAD mismatch.
  const missing = runBash(publishRecheckScript, { TAG: 'v9.9.9', EXPECTED_COMMIT_SHA: commitA });
  assert.notEqual(missing.status, 0);

  git('-C', workDir, 'checkout', '--detach', commitB);
  const headMismatch = runBash(publishRecheckScript, { TAG: 'v0.2.0-light', EXPECTED_COMMIT_SHA: commitA });
  assert.notEqual(headMismatch.status, 0);
  assert.match(headMismatch.stderr, /HEAD/);
});

test('Ed25519 sign/verify roundtrip accepts valid envelope and rejects tampered signature, checksums, tag, repo, or asset', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const { publicKey: otherPublicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  const otherPublicKeyPem = otherPublicKey.export({ type: 'spki', format: 'pem' });
  const repo = 'SUGirlBae/PeerPact';
  const tag = 'v0.2.0';
  const assets = makeFixtureAssets('valid');
  const { sumsText, sigText, envelope } = signReleaseFixture({ repo, tag, privateKey, assets });

  for (const assetName of EXPECTED_ASSETS) {
    const verified = verifyReleaseTrust({
      repo,
      tag,
      sumsText,
      sigText,
      assetName,
      asset: assets[assetName],
      publicKeyPem,
      env: {},
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.repo, repo);
    assert.equal(verified.tag, tag);
    assert.equal(verified.assetName, assetName);
  }

  // Tampered signature byte must fail.
  const rawSig = Buffer.from(envelope.signature, 'base64');
  rawSig[0] ^= 0xff;
  const tamperedSigText = JSON.stringify({ ...envelope, signature: rawSig.toString('base64') });
  assert.throws(
    () => verifyReleaseTrust({ repo, tag, sumsText, sigText: tamperedSigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }),
    (err) => err?.code === 'release_signature_invalid',
  );

  // Wrong public key must fail.
  assert.throws(
    () => verifyReleaseTrust({ repo, tag, sumsText, sigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem: otherPublicKeyPem, env: {} }),
    (err) => err?.code === 'release_signature_invalid',
  );

  // Tampered SHA256SUMS content must fail (stale digest, and also recomputed digest without re-signing).
  const replacedLineSums = sumsText.replace(/^[0-9a-f]{64}  get\.sh$/m, `${'a'.repeat(64)}  get.sh`);
  assert.notEqual(replacedLineSums, sumsText);
  assert.throws(
    () => verifyReleaseTrust({ repo, tag, sumsText: replacedLineSums, sigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }),
    (err) => err?.code === 'release_sums_digest_mismatch',
  );
  const forgedDigestSig = JSON.stringify({
    ...envelope,
    sha256sumsSha256: createHash('sha256').update(Buffer.from(replacedLineSums, 'utf8')).digest('hex'),
  });
  assert.throws(
    () => verifyReleaseTrust({ repo, tag, sumsText: replacedLineSums, sigText: forgedDigestSig, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }),
    (err) => err?.code === 'release_signature_invalid',
  );

  // Tag mismatch, repo mismatch, and asset tampering must fail.
  assert.throws(
    () => verifyReleaseTrust({ repo, tag: 'v0.2.1', sumsText, sigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }),
    (err) => err?.code === 'release_tag_mismatch',
  );
  assert.throws(
    () => verifyReleaseTrust({ repo: 'attacker/PeerPact', tag, sumsText, sigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }),
    (err) => err?.code === 'release_repo_mismatch',
  );
  assert.throws(
    () => verifyReleaseTrust({ repo, tag, sumsText, sigText, assetName: 'get.sh', asset: Buffer.from('corrupted'), publicKeyPem, env: {} }),
    (err) => err?.code === 'asset_sha256_mismatch',
  );

  // Explicit pinned publicKeyPem with env: {} ignores PEERPACT_RELEASE_PUBKEY overrides.
  const prevPubkey = process.env.PEERPACT_RELEASE_PUBKEY;
  process.env.PEERPACT_RELEASE_PUBKEY = otherPublicKeyPem;
  try {
    assert.equal(
      verifyReleaseTrust({ repo, tag, sumsText, sigText, assetName: 'get.sh', asset: assets['get.sh'], publicKeyPem, env: {} }).ok,
      true,
    );
  } finally {
    if (prevPubkey === undefined) delete process.env.PEERPACT_RELEASE_PUBKEY;
    else process.env.PEERPACT_RELEASE_PUBKEY = prevPubkey;
  }
});

test('extracted publish Verify release artifacts script pins PINNED_RELEASE_PUBLIC_KEY_PEM and rejects untrusted keys or extra files', (t) => {
  const { workflow } = loadWorkflow();
  const verifyStep = workflow.jobs.publish.steps.find((s) => s.name === 'Verify release artifacts');
  const nodeScript = extractNodeHeredoc(verifyStep.run);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-release-verify-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  // Mirror `<root>/release/` and `<root>/plugin/scripts/lib/release-trust.mjs` layout used by publish job.
  const releaseDir = path.join(tmp, 'release');
  const libDir = path.join(tmp, 'plugin', 'scripts', 'lib');
  fs.mkdirSync(releaseDir, { recursive: true });
  fs.mkdirSync(libDir, { recursive: true });
  const repoTrustPath = path.join(REPO_ROOT, 'plugin', 'scripts', 'lib', 'release-trust.mjs');
  fs.copyFileSync(repoTrustPath, path.join(libDir, 'release-trust.mjs'));

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const ephemeralPem = publicKey.export({ type: 'spki', format: 'pem' });
  const assets = makeFixtureAssets('ephemeral');
  for (const [name, data] of Object.entries(assets)) {
    fs.writeFileSync(path.join(releaseDir, name), data);
  }
  const { sumsText, sigText } = signReleaseFixture({ repo: 'SUGirlBae/PeerPact', tag: 'v0.2.0', privateKey, assets });
  fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS'), sumsText);
  fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS.sig'), sigText);

  const baseEnv = { ...process.env };
  delete baseEnv.PEERPACT_RELEASE_PUBKEY;
  delete baseEnv.PEERPACT_RELEASE_PUBKEY_FILE;

  // Even when PEERPACT_RELEASE_PUBKEY is set to the ephemeral signer, publish verification must reject it.
  const untrusted = spawnSync(process.execPath, ['--input-type=module'], {
    cwd: releaseDir,
    input: nodeScript,
    env: {
      ...baseEnv,
      REPO: 'SUGirlBae/PeerPact',
      TAG: 'v0.2.0',
      PEERPACT_RELEASE_PUBKEY: ephemeralPem,
    },
    encoding: 'utf8',
    timeout: 15_000,
  });
  assert.notEqual(untrusted.status, 0);
  assert.match(untrusted.stderr, /SHA256SUMS\.sig Ed25519 signature is invalid/);

  // Unexpected extra artifact in release/ must fail the allowlist check.
  fs.writeFileSync(path.join(releaseDir, 'unexpected.bin'), 'evil');
  const extraFile = spawnSync(process.execPath, ['--input-type=module'], {
    cwd: releaseDir,
    input: nodeScript,
    env: {
      ...baseEnv,
      REPO: 'SUGirlBae/PeerPact',
      TAG: 'v0.2.0',
    },
    encoding: 'utf8',
    timeout: 15_000,
  });
  assert.notEqual(extraFile.status, 0);
  assert.match(extraFile.stderr, /Release artifact allowlist mismatch/);

  // Positive end-to-end check of the exact script in an isolated tmp copy pinned to the ephemeral key.
  fs.rmSync(path.join(releaseDir, 'unexpected.bin'));
  const origTrust = fs.readFileSync(repoTrustPath, 'utf8');
  const patchedTrust = origTrust.replace(
    /export const PINNED_RELEASE_PUBLIC_KEY_PEM = `[\s\S]*?`;/,
    `export const PINNED_RELEASE_PUBLIC_KEY_PEM = \`${ephemeralPem}\`;`,
  );
  assert.notEqual(patchedTrust, origTrust);
  fs.writeFileSync(path.join(libDir, 'release-trust.mjs'), patchedTrust);
  const trusted = spawnSync(process.execPath, ['--input-type=module'], {
    cwd: releaseDir,
    input: nodeScript,
    env: {
      ...baseEnv,
      REPO: 'SUGirlBae/PeerPact',
      TAG: 'v0.2.0',
    },
    encoding: 'utf8',
    timeout: 15_000,
  });
  assert.equal(trusted.status, 0, trusted.stderr);
  assert.match(trusted.stdout, /Verified Ed25519 signature and SHA-256 checksums for 8 release assets/);
});
