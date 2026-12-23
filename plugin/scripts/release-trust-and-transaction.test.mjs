import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { spawn, spawnSync } from 'node:child_process';
import {
  createHash,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  compareSemver,
  evaluateVersionTransition,
  loadReleaseState,
  parseSemver,
  saveReleaseState,
} from './lib/release-state.mjs';
import {
  PINNED_RELEASE_PUBLIC_KEY_PEM,
  readStreamWithByteCap,
  verifyGhAttestation,
  verifyReleaseTrust,
} from './lib/release-trust.mjs';
import {
  executeClusterTransaction,
  recoverIncompleteTransaction,
} from './lib/cluster-transaction.mjs';
import {
  MAX_ARCHIVE_ENTRIES,
  applyRemotePluginUpdate,
  checkExternalPluginRelease,
  resolveRemotePluginSource,
  resolveDefaultInstallPaths,
  resolveExternalPluginPaths,
} from './updater.mjs';
import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const UPDATER_PATH = path.join(SCRIPTS_DIR, 'updater.mjs');
const REPO = 'SUGirlBae/PeerPact';
const MANIFEST = {
  name: 'PeerPact',
  author: 'fixture',
  homepage: 'https://example.test',
  repository: 'https://example.test',
};
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const PUBLIC_KEY_PEM = publicKey.export({ type: 'spki', format: 'pem' });

const FULL_COMMIT = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
const OTHER_COMMIT = 'b1b2c3d4e5f60718293a4b5c6d7e8f9012345678';

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function signedEnvelope(sumsText, { repo = REPO, tag = 'v1.2.3', key = privateKey } = {}) {
  const sumsDigest = sha256(Buffer.from(sumsText, 'utf8'));
  const message = `peerpact-release-v1\nrepo=${repo}\ntag=${tag}\nsha256sums=${sumsDigest}\n${sumsText}`;
  return JSON.stringify({
    schemaVersion: 1,
    repo,
    tag,
    sha256sumsSha256: sumsDigest,
    signature: sign(null, Buffer.from(message, 'utf8'), key).toString('base64'),
  });
}

function signedAsset(asset, assetName = 'peerpact-plugin.tar.gz', options = {}) {
  const sumsText = `${sha256(asset)}  ${assetName}\n`;
  return { sumsText, sigText: signedEnvelope(sumsText, options) };
}

function response(status, body, headers = {}) {
  const buffer = Buffer.isBuffer(body)
    ? body
    : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: new Headers(headers),
    body: Readable.toWeb(Readable.from([buffer])),
    async json() { return JSON.parse(buffer.toString('utf8')); },
    async text() { return buffer.toString('utf8'); },
  };
}

function buildTarGz(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data || '');
    const header = Buffer.alloc(512);
    header.write(entry.name, 0, 'utf8');
    header.write('0000644\0', 100, 'utf8');
    header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'utf8');
    header[156] = (entry.type || '0').charCodeAt(0);
    if (entry.linkname) header.write(entry.linkname, 157, 'utf8');
    header.write('ustar\0', 257, 'utf8');
    header.write('00', 263, 'utf8');
    header.write('        ', 148, 'utf8');
    let checksum = 0;
    for (const byte of header) checksum += byte;
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 'utf8');
    chunks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  chunks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(chunks));
}

function pluginTar() {
  return buildTarGz([
    { name: 'plugin/', type: '5' },
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'plugin/scripts/runtime.mjs', data: 'export const release = true;\n' },
  ]);
}

function writeOldCluster(root) {
  const pluginDir = path.join(root, 'home', 'plugins', 'peerpact');
  const binaryPath = path.join(root, 'home', 'bin', 'peerpact-node.exe');
  fs.mkdirSync(path.join(pluginDir, 'scripts'), { recursive: true });
  fs.mkdirSync(path.dirname(binaryPath), { recursive: true });
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'old plugin\n');
  fs.writeFileSync(binaryPath, 'old binary\n');
  return { pluginDir, binaryPath };
}

function attestationFor(asset, tag = 'v1.2.3', commit = FULL_COMMIT) {
  const digest = createHash('sha256').update(asset).digest('hex');
  return JSON.stringify([{
    verificationResult: {
      statement: { subject: [{ name: 'peerpact-plugin.tar.gz', digest: { sha256: digest } }] },
      signature: { certificate: {
        githubWorkflowRef: `SUGirlBae/PeerPact/.github/workflows/release.yml@refs/tags/${tag}`,
        githubWorkflowSha: commit,
        sourceRepositoryDigest: commit,
        sourceRepositoryOwner: 'SUGirlBae',
        sourceRepositoryName: 'PeerPact',
      } },
    },
    repository: REPO,
  }]);
}

function releaseFixture(tag = 'v1.2.3', commit = FULL_COMMIT) {
  const asset = pluginTar();
  const { sumsText, sigText } = signedAsset(asset, 'peerpact-plugin.tar.gz', { tag });
  const manifest = {
    tag_name: tag,
    draft: false,
    prerelease: tag.includes('-'),
    target_commitish: commit,
    assets: [
      { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/plugin' },
      { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
      { name: 'SHA256SUMS.sig', browser_download_url: 'https://downloads.example.test/sig' },
    ],
  };
  const fetchImpl = async (url) => {
    if (url.endsWith('/releases/latest')) return response(200, manifest);
    if (url.includes('/git/ref/tags/')) return response(200, { ref: `refs/tags/${tag}`, object: { type: 'commit', sha: commit } });
    if (url.endsWith('/sums')) return response(200, sumsText);
    if (url.endsWith('/sig')) return response(200, sigText);
    if (url.endsWith('/plugin')) return response(200, asset);
    return response(404, { message: 'not found' });
  };
  return { asset, sumsText, sigText, manifest, fetchImpl };
}

function expectCode(code) {
  return (error) => {
    assert.equal(error?.code, code, error?.stack || String(error));
    return true;
  };
}

test('release state round-trips outside plugin.json and enforces channel/version policy', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-release-state-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginJson = path.join(tmp, 'plugin.json');
  const originalManifest = `${JSON.stringify(MANIFEST, null, 2)}\n`;
  fs.writeFileSync(pluginJson, originalManifest);
  const stateFile = path.join(tmp, 'state', 'release-state.json');

  assert.equal(loadReleaseState(stateFile).schemaVersion, 1);
  assert.equal(loadReleaseState(stateFile).channel, 'stable');
  assert.equal(loadReleaseState(stateFile).allowDowngrade, false);
  const state = {
    ...loadReleaseState(stateFile),
    channel: 'beta',
    installedTag: 'v1.2.3-beta.1',
    installedVersion: '1.2.3-beta.1',
    installedCommit: 'abc123',
    installedDigest: 'a'.repeat(64),
    lastKnownGood: { tag: 'v1.2.2', version: '1.2.2', commit: 'def456', digest: 'b'.repeat(64) },
    updatedAt: '2026-12-18T00:00:00.000Z',
  };
  saveReleaseState(stateFile, state);
  assert.deepEqual(loadReleaseState(stateFile), state);
  assert.equal(fs.readFileSync(pluginJson, 'utf8'), originalManifest);
  assert.deepEqual(Object.keys(JSON.parse(originalManifest)).sort(), ['author', 'homepage', 'name', 'repository']);

  assert.deepEqual(parseSemver('v1.2.3-beta.2'), {
    major: 1,
    minor: 2,
    patch: 3,
    prerelease: ['beta', 2],
    version: '1.2.3-beta.2',
  });
  assert.equal(compareSemver('1.2.3-beta.2', '1.2.3-beta.10') < 0, true);
  assert.equal(compareSemver('1.2.3-beta.10', '1.2.3') < 0, true);
  assert.equal(evaluateVersionTransition({ channel: 'stable', currentVersion: '1.2.2', nextVersion: 'v1.2.3' }).ok, true);
  assert.equal(evaluateVersionTransition({ channel: 'stable', nextVersion: 'v1.2.3-rc.1' }).code, 'prerelease_disallowed_on_stable');
  assert.equal(evaluateVersionTransition({ channel: 'beta', nextVersion: 'v1.2.3-rc.1' }).ok, true);
  assert.equal(evaluateVersionTransition({ currentVersion: '1.2.3', nextVersion: '1.2.2' }).code, 'downgrade_blocked');
  assert.equal(evaluateVersionTransition({ currentVersion: '1.2.3', nextVersion: '1.2.2', allowDowngrade: true }).ok, true);
});

test('Ed25519 trust verifies exact envelope before asset hash and rejects tampering and unsafe sums', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-release-trust-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const asset = Buffer.from('signed plugin archive');
  const { sumsText, sigText } = signedAsset(asset);
  const verified = verifyReleaseTrust({
    sumsText,
    sigText,
    asset,
    assetName: 'peerpact-plugin.tar.gz',
    repo: REPO,
    tag: 'v1.2.3',
    publicKeyPem: PUBLIC_KEY_PEM,
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.assetDigest, sha256(asset));
  assert.match(PINNED_RELEASE_PUBLIC_KEY_PEM, /^-----BEGIN PUBLIC KEY-----/);
  assert.doesNotMatch(PINNED_RELEASE_PUBLIC_KEY_PEM, /PRIVATE KEY/);

  assert.throws(() => verifyReleaseTrust({
    sumsText, sigText, asset: Buffer.from('tampered'), assetName: 'peerpact-plugin.tar.gz', repo: REPO, tag: 'v1.2.3', publicKeyPem: PUBLIC_KEY_PEM,
  }), expectCode('asset_sha256_mismatch'));
  assert.throws(() => verifyReleaseTrust({
    sumsText, sigText, asset, assetName: 'peerpact-plugin.tar.gz', repo: 'other/repo', tag: 'v1.2.3', publicKeyPem: PUBLIC_KEY_PEM,
  }), expectCode('release_repo_mismatch'));
  assert.throws(() => verifyReleaseTrust({
    sumsText, sigText: signedEnvelope(sumsText, { tag: 'v9.9.9' }), asset, assetName: 'peerpact-plugin.tar.gz', repo: REPO, tag: 'v1.2.3', publicKeyPem: PUBLIC_KEY_PEM,
  }), expectCode('release_tag_mismatch'));
  assert.throws(() => verifyReleaseTrust({
    sumsText, sigText, asset, assetName: '../peerpact-plugin.tar.gz', repo: REPO, tag: 'v1.2.3', publicKeyPem: PUBLIC_KEY_PEM,
  }), expectCode('asset_not_allowed'));

  for (const badSums of [
    `${sha256(asset)}  ../peerpact-plugin.tar.gz\n`,
    `${sha256(asset)}  peerpact-plugin.tar.gz\n${'0'.repeat(64)}  peerpact-plugin.tar.gz\n`,
    `${sha256(asset)}  not-allowed.txt\n`,
  ]) {
    assert.throws(() => verifyReleaseTrust({
      sumsText: badSums,
      sigText: signedEnvelope(badSums),
      asset,
      assetName: 'peerpact-plugin.tar.gz',
      repo: REPO,
      tag: 'v1.2.3',
      publicKeyPem: PUBLIC_KEY_PEM,
    }), expectCode('invalid_sha256sums'));
  }

  const keyFile = path.join(tmp, 'release-public.pem');
  fs.writeFileSync(keyFile, PUBLIC_KEY_PEM);
  assert.equal(verifyReleaseTrust({
    sumsText, sigText, asset, assetName: 'peerpact-plugin.tar.gz', repo: REPO, tag: 'v1.2.3', env: { PEERPACT_RELEASE_PUBKEY_FILE: keyFile },
  }).ok, true);
  assert.throws(() => verifyReleaseTrust({
    sumsText, sigText, asset, assetName: 'peerpact-plugin.tar.gz', repo: REPO, tag: 'v1.2.3', publicKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  }), expectCode('invalid_release_public_key'));
});

test('stream byte cap rejects declared and streamed overflow before unbounded buffering and times out', async () => {
  const declared = response(200, 'small', { 'content-length': '100' });
  await assert.rejects(
    () => readStreamWithByteCap(declared, { maxBytes: 10 }),
    expectCode('archive_size_exceeded'),
  );

  let pulled = 0;
  const streamed = {
    headers: new Headers({ 'content-length': '4' }),
    body: new ReadableStream({
      pull(controller) {
        pulled += 1;
        controller.enqueue(Buffer.from('1234'));
        if (pulled === 2) controller.close();
      },
    }),
  };
  await assert.rejects(
    () => readStreamWithByteCap(streamed, { maxBytes: 6 }),
    expectCode('archive_size_exceeded'),
  );
  assert.equal(pulled <= 2, true);

  const stalled = {
    headers: new Headers(),
    body: new ReadableStream({ pull() { return new Promise(() => {}); } }),
  };
  await assert.rejects(
    () => readStreamWithByteCap(stalled, { maxBytes: 10, timeoutMs: 20 }),
    expectCode('archive_timeout'),
  );
  const valid = await readStreamWithByteCap(response(200, 'abc'), { maxBytes: 3 });
  assert.equal(valid.toString('utf8'), 'abc');
});

test('GitHub attestation uses execFileSync without a shell', () => {
  const calls = [];
  const digest = 'a'.repeat(64);
  const commit = FULL_COMMIT;
  const result = verifyGhAttestation({
    assetPath: 'C:\\release\\peerpact-plugin.tar.gz',
    repo: REPO,
    expectedDigest: digest,
    expectedTag: 'v1.2.3',
    expectedCommit: commit,
    runner(command, args, options) {
      calls.push({ command, args, options });
      return JSON.stringify([{
        verificationResult: {
          statement: { subject: [{ digest: { sha256: digest } }] },
          signature: { certificate: {
            githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`,
            githubWorkflowSha: commit,
            sourceRepositoryDigest: commit,
            sourceRepositoryOwner: 'SUGirlBae',
            sourceRepositoryName: 'PeerPact',
          } },
        },
        workflow: `${REPO}/.github/workflows/release.yml`,
      }]);
    },
  });
  assert.equal(result.verified, true);
  assert.equal(result.digest, digest);
  assert.equal(calls[0].command, 'gh');
  assert.deepEqual(calls[0].args.slice(0, 2), ['attestation', 'verify']);
  assert.equal(calls[0].options.shell, false);
  assert.equal(calls[0].args.includes(REPO), true);
  assert.equal(calls[0].args.includes(`${REPO}/.github/workflows/release.yml`), true);
});

test('cluster transaction snapshots and commits binary then plugin then health with durable phases', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-transaction-ok-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'update-state');
  const calls = [];
  const result = await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'c'.repeat(64) },
    applyBinary() { calls.push('binary'); fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { calls.push('plugin'); fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { calls.push('health'); return { ok: true }; },
  });
  assert.deepEqual(calls, ['binary', 'plugin', 'health']);
  assert.equal(result.status, 'ready');
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'new binary\n');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'new plugin\n');
  assert.equal(fs.existsSync(path.join(stateDir, 'update.lock')), false);
  const journal = JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(journal.phase, 'ready');
  assert.deepEqual(journal.history.map((entry) => entry.phase), ['checked', 'verified', 'prepared', 'committing', 'ready']);
  assert.equal(fs.existsSync(path.join(stateDir, 'lkg', journal.txId, 'plugin', 'plugin.json')), true);
  assert.equal(fs.existsSync(path.join(stateDir, 'lkg', journal.txId, 'binaries', '0')), true);
  const state = loadReleaseState(path.join(stateDir, 'release-state.json'));
  assert.equal(state.installedVersion, '1.2.3');
  assert.equal(state.pendingTransaction, null);
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8'))).sort(), ['author', 'homepage', 'name', 'repository']);
});

test('cluster transaction deterministically restores BOTH binary and plugin at every mutation fault seam', async (t) => {
  for (const seam of ['applyBinary', 'applyPlugin', 'verifyHealth']) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `peerpact-transaction-${seam}-`));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const { pluginDir, binaryPath } = writeOldCluster(tmp);
    const stateDir = path.join(tmp, 'update-state');
    const rollbacks = [];
    await assert.rejects(() => executeClusterTransaction({
      stateDir,
      pluginDir,
      binaryPaths: [binaryPath],
      applyBinary() {
        fs.writeFileSync(binaryPath, 'partial binary\n');
        if (seam === 'applyBinary') throw new Error('binary fault');
      },
      applyPlugin() {
        fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'partial plugin\n');
        if (seam === 'applyPlugin') throw new Error('plugin fault');
      },
      verifyHealth(ctx) {
        if (ctx?.rollback) return { ok: true };
        if (seam === 'verifyHealth') throw new Error('health fault');
        return { ok: true };
      },
      rollbackBinary() { rollbacks.push('binary'); },
      rollbackPlugin() { rollbacks.push('plugin'); },
    }), new RegExp(seam === 'applyBinary' ? 'binary fault' : seam === 'applyPlugin' ? 'plugin fault' : 'health fault'));
    assert.deepEqual(rollbacks, ['plugin', 'binary'], seam);
    assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n', seam);
    assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n', seam);
    const journal = JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8'));
    assert.equal(journal.phase, 'rolled_back', seam);
    assert.equal(loadReleaseState(path.join(stateDir, 'release-state.json')).pendingTransaction, null);
  }
});

test('incomplete committing transaction recovers idempotently and stale PID lock is reclaimed', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-transaction-recover-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'update-state');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(stateDir, 'update.lock'), JSON.stringify({ pid: 1073741824, txId: 'stale' }));
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { throw new Error('stop for recovery fixture'); },
  }), /stop for recovery fixture/);

  const journalFile = path.join(stateDir, 'transaction.json');
  const journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  journal.phase = 'committing';
  fs.writeFileSync(journalFile, JSON.stringify(journal));
  fs.writeFileSync(binaryPath, 'corrupt binary\n');
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'corrupt plugin\n');
  const recovered = await recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(recovered.status, 'rolled_back');
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
  assert.equal((await recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  })).status, 'rolled_back');
});

test('remote updater verifies signed archive, applies through transaction, and blocks downgrade', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-remote-transaction-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir } = writeOldCluster(tmp);
  const home = path.join(tmp, 'home');
  const stateDir = path.join(tmp, 'remote-state');
  const fixture = releaseFixture();
  const result = await applyRemotePluginUpdate({
    targetDir: pluginDir,
    stateDir,
    fetchImpl: fixture.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: { HOME: home, USERPROFILE: home },
    repo: REPO,
    attestationRunner: () => attestationFor(fixture.asset),
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(result.status, 'ready');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'export const release = true;\n');
  assert.equal(loadReleaseState(path.join(stateDir, 'release-state.json')).installedTag, 'v1.2.3');

  const older = releaseFixture('v1.2.2');
  await assert.rejects(() => applyRemotePluginUpdate({
    targetDir: pluginDir,
    stateDir,
    fetchImpl: older.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: { HOME: home, USERPROFILE: home },
    repo: REPO,
    attestationRunner: () => attestationFor(older.asset, 'v1.2.2'),
    verifyHealth() { return { ok: true }; },
  }), expectCode('downgrade_blocked'));
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'export const release = true;\n');
});

test('remote updater rejects missing signature, traversal, links, and excess entries before staging', async (t) => {
  const missingSig = releaseFixture();
  missingSig.manifest.assets = missingSig.manifest.assets.filter((asset) => asset.name !== 'SHA256SUMS.sig');
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: missingSig.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    repo: REPO,
    env: {},
  }), /SHA256SUMS\.sig/i);

  for (const [name, entries, code] of [
    ['traversal', [{ name: 'plugin/../escape', data: 'bad' }], 'unsafe_archive_path'],
    ['absolute', [{ name: '/plugin/plugin.json', data: JSON.stringify(MANIFEST) }], 'unsafe_archive_path'],
    ['symlink', [
      { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
      { name: 'plugin/link', type: '2', linkname: '/etc/passwd' },
    ], 'unsafe_archive_link'],
    ['entry-count', [
      { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
      { name: 'plugin/one', data: '1' },
      { name: 'plugin/two', data: '2' },
    ], 'archive_entry_count_exceeded'],
  ]) {
    const asset = buildTarGz(entries);
    const signed = signedAsset(asset);
    const fixture = releaseFixture();
    fixture.fetchImpl = async (url) => {
      if (url.endsWith('/releases/latest')) return response(200, fixture.manifest);
      if (url.includes('/git/ref/tags/')) return response(200, { ref: 'refs/tags/v1.2.3', object: { type: 'commit', sha: FULL_COMMIT } });
      if (url.endsWith('/sums')) return response(200, signed.sumsText);
      if (url.endsWith('/sig')) return response(200, signed.sigText);
      if (url.endsWith('/plugin')) return response(200, asset);
      return response(404, {});
    };
    await assert.rejects(() => resolveRemotePluginSource({
      fetchImpl: fixture.fetchImpl,
      publicKeyPem: PUBLIC_KEY_PEM,
      repo: REPO,
      env: {},
      attestationRunner: () => attestationFor(asset),
      maxArchiveEntries: name === 'entry-count' ? 2 : 100,
    }), expectCode(code), name);
  }
});

test('verify-release CLI emits JSON and fails closed with nonzero status', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-verify-cli-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const asset = Buffer.from('cli signed asset');
  const { sumsText, sigText } = signedAsset(asset);
  const sumsFile = path.join(tmp, 'SHA256SUMS');
  const sigFile = path.join(tmp, 'SHA256SUMS.sig');
  const assetFile = path.join(tmp, 'peerpact-plugin.tar.gz');
  const keyFile = path.join(tmp, 'public.pem');
  fs.writeFileSync(sumsFile, sumsText);
  fs.writeFileSync(sigFile, sigText);
  fs.writeFileSync(assetFile, asset);
  fs.writeFileSync(keyFile, PUBLIC_KEY_PEM);
  const args = [
    UPDATER_PATH,
    'verify-release',
    '--sums', sumsFile,
    '--sig', sigFile,
    '--asset', assetFile,
    '--asset-name', 'peerpact-plugin.tar.gz',
    '--repo', REPO,
    '--tag', 'v1.2.3',
    '--pubkey-file', keyFile,
  ];
  const valid = spawnSync(process.execPath, args, { encoding: 'utf8' });
  assert.equal(valid.status, 0, valid.stdout + valid.stderr);
  assert.equal(JSON.parse(valid.stdout).ok, true);
  fs.writeFileSync(assetFile, 'tampered');
  const invalid = spawnSync(process.execPath, args, { encoding: 'utf8' });
  assert.notEqual(invalid.status, 0);
  const output = JSON.parse(invalid.stdout);
  assert.equal(output.ok, false);
  assert.equal(output.error.code, 'asset_sha256_mismatch');
});


test('recovery finishes pre-snapshot transactions without requiring LKG files', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-recover-checked-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'update-state');
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    verifyCandidate() { throw new Error('candidate rejected before snapshot'); },
    verifyHealth() { return { ok: true }; },
  }), /candidate rejected/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8')).phase, 'checked');
  const recovered = await recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(recovered.status, 'rolled_back');
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
  assert.equal(loadReleaseState(path.join(stateDir, 'release-state.json')).pendingTransaction, null);
  assert.equal((await recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  })).status, 'rolled_back');
});

test('recovery restores previous release metadata together with cluster files', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-recover-metadata-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'update-state');
  const releaseStateFile = path.join(stateDir, 'release-state.json');
  saveReleaseState(releaseStateFile, {
    ...loadReleaseState(releaseStateFile),
    installedTag: 'v1.0.0',
    installedVersion: '1.0.0',
    installedCommit: 'oldcommit',
    installedDigest: 'a'.repeat(64),
  });
  await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.1.0', version: '1.1.0', commit: FULL_COMMIT, digest: 'b'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(loadReleaseState(releaseStateFile).installedVersion, '1.1.0');
  const journalFile = path.join(stateDir, 'transaction.json');
  const journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  journal.phase = 'committing';
  fs.writeFileSync(journalFile, JSON.stringify(journal));
  await recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
  const restored = loadReleaseState(releaseStateFile);
  assert.equal(restored.installedVersion, '1.0.0');
  assert.equal(restored.installedCommit, 'oldcommit');
  assert.equal(restored.pendingTransaction, null);
});

test('remote updater persists and honors beta channel without repeating an override', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-beta-channel-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir } = writeOldCluster(tmp);
  const home = path.join(tmp, 'home');
  const stateDir = path.join(tmp, 'remote-state');
  const stateFile = path.join(stateDir, 'release-state.json');
  saveReleaseState(stateFile, { ...loadReleaseState(stateFile), channel: 'beta', installedVersion: '1.0.0' });
  const fixture = releaseFixture('v1.1.0-beta.1');
  const result = await applyRemotePluginUpdate({
    targetDir: pluginDir,
    stateDir,
    fetchImpl: fixture.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: { HOME: home, USERPROFILE: home },
    repo: REPO,
    attestationRunner: () => attestationFor(fixture.asset, 'v1.1.0-beta.1'),
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(result.status, 'ready');
  const state = loadReleaseState(stateFile);
  assert.equal(state.channel, 'beta');
  assert.equal(state.installedVersion, '1.1.0-beta.1');
});


test('remote transport requires HTTPS unless loopback HTTP is explicitly enabled', async () => {
  const manifestUrl = 'http://127.0.0.1:8787/repos/SUGirlBae/PeerPact/releases/latest';
  let called = false;
  const fetchImpl = async () => {
    called = true;
    return response(500, { message: 'stopped after transport gate' });
  };
  await assert.rejects(() => resolveRemotePluginSource({
    manifestUrl,
    releasesListUrl: manifestUrl,
    fetchImpl,
    env: {},
  }), expectCode('insecure_release_url'));
  assert.equal(called, false);
  await assert.rejects(() => resolveRemotePluginSource({
    manifestUrl,
    releasesListUrl: manifestUrl,
    fetchImpl,
    env: {},
    allowLoopbackHttp: true,
  }), /HTTP 500/);
  assert.equal(called, true);
  called = false;
  await assert.rejects(() => resolveRemotePluginSource({
    manifestUrl,
    releasesListUrl: manifestUrl,
    fetchImpl,
    env: { PEERPACT_ALLOW_LOOPBACK_TEST_HTTP: '1' },
  }), /HTTP 500/);
  assert.equal(called, true);
});


test('attestation verifier enforces signer workflow and strict subject/workflow/ref claims', () => {
  const assetPath = 'C:\\release\\peerpact-plugin.tar.gz';
  const digest = 'a'.repeat(64);
  const claims = [{
    verificationResult: {
      statement: {
        predicateType: 'https://slsa.dev/provenance/v1',
        subject: [{ name: 'peerpact-plugin.tar.gz', digest: { sha256: digest } }],
      },
      signature: {
        certificate: {
          githubWorkflowTrigger: 'push',
          githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`,
          githubWorkflowSha: FULL_COMMIT,
          sourceRepositoryDigest: FULL_COMMIT,
          sourceRepositoryOwner: 'SUGirlBae',
          sourceRepositoryName: 'PeerPact',
        },
      },
    },
    repository: REPO,
    workflow: `${REPO}/.github/workflows/release.yml`,
  }];
  const calls = [];
  const options = {
    assetPath,
    repo: REPO,
    expectedTag: 'v1.2.3',
    expectedCommit: FULL_COMMIT,
    expectedDigest: digest,
    expectedWorkflow: `${REPO}/.github/workflows/release.yml`,
    requireAttestation: true,
    runner(command, args, execOptions) {
      calls.push({ command, args, execOptions });
      return JSON.stringify(claims);
    },
  };
  const result = verifyGhAttestation(options);
  assert.equal(result.verified, true);
  assert.equal(result.digest, digest);
  assert.equal(result.workflow, `${REPO}/.github/workflows/release.yml`);
  assert.equal(calls[0].command, 'gh');
  assert.equal(calls[0].args[0], 'attestation');
  assert.equal(calls[0].args[1], 'verify');
  assert.equal(calls[0].args.includes('--signer-workflow'), true);
  assert.equal(calls[0].args.includes(`${REPO}/.github/workflows/release.yml`), true);
  assert.equal(calls[0].execOptions.shell, false);

  const wrong = (mutate, code) => {
    const bad = structuredClone(claims);
    mutate(bad[0]);
    assert.throws(() => verifyGhAttestation({ ...options, runner: () => JSON.stringify(bad) }), expectCode(code));
  };
  wrong((entry) => { entry.verificationResult.statement.subject[0].digest.sha256 = 'b'.repeat(64); }, 'attestation_digest_mismatch');
  wrong((entry) => { entry.verificationResult.signature.certificate.githubWorkflowRef = 'evil/repo/.github/workflows/release.yml@refs/tags/v1.2.3'; }, 'attestation_identity_mismatch');
  wrong((entry) => { entry.workflow = 'evil/repo/.github/workflows/release.yml'; entry.verificationResult.signature.certificate.githubWorkflowRef = 'evil/repo/.github/workflows/release.yml@refs/tags/v1.2.3'; }, 'attestation_identity_mismatch');
  wrong((entry) => { entry.verificationResult.signature.certificate.githubWorkflowRef = `${REPO}/.github/workflows/release.yml@refs/tags/v9.9.9`; }, 'attestation_ref_mismatch');
  wrong((entry) => { entry.verificationResult.signature.certificate.sourceRepositoryDigest = 'deadbeef'; entry.verificationResult.signature.certificate.githubWorkflowSha = 'deadbeef'; }, 'attestation_identity_mismatch');
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => 'not-json' }), expectCode('attestation_malformed'));
  const mixedCommit = structuredClone(claims);
  mixedCommit[0].verificationResult.signature.certificate.sourceRepositoryDigest = OTHER_COMMIT;
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => JSON.stringify(mixedCommit) }), expectCode('attestation_identity_mismatch'));
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => '[]' }), expectCode('attestation_malformed'));
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => { throw new Error('gh failed'); } }), expectCode('attestation_verification_failed'));
});

test('remote HTTPS release requires verified attestation before extraction, while loopback test HTTP can opt out', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-attestation-gate-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir } = writeOldCluster(tmp);
  const fixture = releaseFixture();
  const baseOptions = {
    targetDir: pluginDir,
    stateDir: path.join(tmp, 'state'),
    fetchImpl: fixture.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
  };
  await assert.rejects(() => applyRemotePluginUpdate({
    ...baseOptions,
    attestationRunner() { throw new Error('release has no provenance'); },
  }), expectCode('attestation_verification_failed'));
  for (const [badOutput, code] of [
    ['not-json', 'attestation_malformed'],
    ['[]', 'attestation_malformed'],
    [JSON.stringify([{ verificationResult: { statement: { subject: [{ digest: { sha256: 'f'.repeat(64) } }] }, signature: { certificate: { githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`, githubWorkflowSha: 'abc123', sourceRepositoryDigest: 'abc123', sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact' } } } }]), 'attestation_digest_mismatch'],
    [JSON.stringify([{ workflow: 'evil/repo/.github/workflows/release.yml', verificationResult: { statement: { subject: [{ digest: { sha256: sha256(fixture.asset) } }] }, signature: { certificate: { githubWorkflowRef: 'evil/repo/.github/workflows/release.yml@refs/tags/v1.2.3', githubWorkflowSha: 'abc123', sourceRepositoryDigest: 'abc123' } } } }]), 'attestation_identity_mismatch'],
    [JSON.stringify([{ verificationResult: { statement: { subject: [{ digest: { sha256: sha256(fixture.asset) } }] }, signature: { certificate: { githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/v9.9.9`, githubWorkflowSha: 'abc123', sourceRepositoryDigest: 'abc123', sourceRepositoryOwner: 'SUGirlBae', sourceRepositoryName: 'PeerPact' } } } }]), 'attestation_ref_mismatch'],
  ]) {
    await assert.rejects(() => applyRemotePluginUpdate({
      ...baseOptions,
      attestationRunner: () => badOutput,
    }), expectCode(code));
  }
  const assertUnchanged = () => assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
  assertUnchanged();

  const ok = await applyRemotePluginUpdate({
    ...baseOptions,
    attestationRunner: () => attestationFor(fixture.asset),
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(ok.status, 'ready');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'export const release = true;\n');

  const loopbackFixture = releaseFixture('v1.2.4');
  const loopbackFetch = async (url) => {
    if (url.includes('/releases/latest')) {
      return response(200, {
        ...loopbackFixture.manifest,
        assets: loopbackFixture.manifest.assets.map((asset) => ({ ...asset, browser_download_url: asset.browser_download_url.replace('https://downloads.example.test', 'http://127.0.0.1:8787') })),
      });
    }
    if (url.includes('/git/ref/tags/')) throw new Error('loopback opt-out must not call /git/ref/tags');
    const localPath = new URL(url).pathname;
    const target = localPath.endsWith('/sums')
      ? 'https://downloads.example.test/sums'
      : localPath.endsWith('/sig')
        ? 'https://downloads.example.test/sig'
        : 'https://downloads.example.test/plugin';
    return loopbackFixture.fetchImpl(target);
  };
  const staged = await resolveRemotePluginSource({
    manifestUrl: 'http://127.0.0.1:8787/repos/SUGirlBae/PeerPact/releases/latest',
    releasesListUrl: 'http://127.0.0.1:8787/repos/SUGirlBae/PeerPact/releases?per_page=10',
    fetchImpl: loopbackFetch,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: { PEERPACT_ALLOW_LOOPBACK_TEST_HTTP: '1' },
    repo: REPO,
  });
  assert.equal(staged.version, 'v1.2.4');
  staged.cleanup();
});

test('transaction requires health verifier before mutation, rolls back health false, and advances lastKnownGood', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-health-proof-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  let mutated = false;
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.0.0', version: '1.0.0', commit: 'c1', digest: 'a'.repeat(64) },
    applyBinary() { mutated = true; },
  }), expectCode('missing_health_verifier'));
  assert.equal(mutated, false);

  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.0.0', version: '1.0.0', commit: 'c1', digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth(ctx) {
      if (ctx?.rollback) return { ok: false };
      return { ok: false };
    },
  }), (error) => error?.code === 'health_check_failed' || (Array.isArray(error?.errors) && error.errors.some((item) => item?.code === 'health_check_failed')));
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');

  await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: 'c2', digest: 'b'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  const state = loadReleaseState(path.join(stateDir, 'release-state.json'));
  assert.equal(state.installedVersion, '1.2.3');
  assert.equal(state.lastKnownGood.tag, 'v1.2.3');
  assert.equal(state.lastKnownGood.digest, 'b'.repeat(64));
  assert.equal(typeof state.lastKnownGood.verifiedAt, 'string');
});

test('recovery rejects tampered snapshot and uncontained journal paths without destroying live files', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-journal-integrity-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  const options = {
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    release: { tag: 'v1.0.0', version: '1.0.0', commit: 'c1', digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  };
  await executeClusterTransaction(options);
  const journalFile = path.join(stateDir, 'transaction.json');
  const journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  journal.phase = 'committing';
  fs.writeFileSync(journalFile, JSON.stringify(journal));
  const snapshotFile = path.join(journal.snapshotDir, 'plugin', 'scripts', 'runtime.mjs');
  fs.writeFileSync(snapshotFile, 'tampered snapshot\n');
  await assert.rejects(() => recoverIncompleteTransaction(options), expectCode('snapshot_integrity_failed'));
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'new plugin\n');

  const outside = path.join(tmp, 'outside', 'peerpact-node.exe');
  fs.mkdirSync(path.dirname(outside), { recursive: true });
  fs.writeFileSync(outside, 'keep outside\n');
  const badJournal = structuredClone(journal);
  badJournal.binaries[0].path = outside;
  fs.writeFileSync(journalFile, JSON.stringify(badJournal));
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n');
  await assert.rejects(() => recoverIncompleteTransaction(options), expectCode('uncontained_journal_path'));
  assert.equal(fs.readFileSync(outside, 'utf8'), 'keep outside\n');

  badJournal.pluginDir = tmp;
  badJournal.binaries[0].path = binaryPath;
  badJournal.allowedPluginRoots = [tmp];
  badJournal.allowedBinaryPaths = [outside];
  badJournal.allowedBinaryRoots = [path.dirname(outside)];
  badJournal.releaseStateFile = path.join(tmp, 'outside-release.json');
  fs.writeFileSync(journalFile, JSON.stringify(badJournal));
  await assert.rejects(() => recoverIncompleteTransaction(options), expectCode('uncontained_journal_path'));
  assert.equal(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8'), JSON.stringify(MANIFEST));
});

test('archive caps enforce entry count, compressed cap, uncompressed cap, and compression ratio', async (t) => {
  assert.equal(MAX_ARCHIVE_ENTRIES, 2000);
  const fixture = releaseFixture();
  const signedBomb = (bomb, tag = 'v1.2.3') => {
    const signed = signedAsset(bomb, 'peerpact-plugin.tar.gz', { tag });
    return async (url) => {
      if (url.endsWith('/releases/latest')) {
        return response(200, {
          ...fixture.manifest,
          tag_name: tag,
          assets: fixture.manifest.assets.map((asset) => ({
            ...asset,
            browser_download_url: asset.browser_download_url.replace('https://downloads.example.test', 'https://downloads.example.test'),
          })),
        });
      }
      if (url.includes('/git/ref/tags/')) return response(200, { ref: 'refs/tags/v1.2.3', object: { type: 'commit', sha: FULL_COMMIT } });
      if (url.endsWith('/sums')) return response(200, signed.sumsText);
      if (url.endsWith('/sig')) return response(200, signed.sigText);
      if (url.endsWith('/plugin')) return response(200, bomb);
      return response(404, {});
    };
  };
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: fixture.fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    requireAttestation: false,
    allowLoopbackHttp: false,
    maxArchiveBytes: 32,
  }), expectCode('archive_size_exceeded'));

  const bomb = buildTarGz([
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'plugin/zeros.bin', data: Buffer.alloc(2 * 1024 * 1024) },
  ]);
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: signedBomb(bomb),
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    attestationRunner: () => attestationFor(bomb),
    maxUncompressedBytes: 1024 * 1024,
  }), expectCode('archive_size_exceeded'));
  const ratioBomb = buildTarGz([
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'plugin/zeros.bin', data: Buffer.alloc(17 * 1024 * 1024) },
  ]);
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: signedBomb(ratioBomb),
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    attestationRunner: () => attestationFor(ratioBomb),
    maxCompressionRatio: 40,
  }), expectCode('archive_size_exceeded'));

  const many = [{ name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) }];
  for (let index = 0; index < MAX_ARCHIVE_ENTRIES; index += 1) {
    many.push({ name: `plugin/f${index}`, data: 'x' });
  }
  const manyTar = buildTarGz(many);
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: signedBomb(manyTar),
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    attestationRunner: () => attestationFor(manyTar),
  }), expectCode('archive_entry_count_exceeded'));
});


function fullAttestationFor(asset, { tag = 'v1.2.3', commit = FULL_COMMIT, certificate = {} } = {}) {
  const digest = sha256(asset);
  return JSON.stringify([{
    verificationResult: {
      statement: { subject: [{ name: 'peerpact-plugin.tar.gz', digest: { sha256: digest } }] },
      signature: { certificate: {
        githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/${tag}`,
        githubWorkflowSha: commit,
        sourceRepositoryDigest: commit,
        sourceRepositoryOwner: 'SUGirlBae',
        sourceRepositoryName: 'PeerPact',
        ...certificate,
      } },
    },
    repository: REPO,
  }]);
}

function commitFetchResponse(tag, commit = FULL_COMMIT) {
  return response(200, { ref: `refs/tags/${tag}`, object: { type: 'commit', sha: commit } });
}

test('applyRemotePluginUpdate does not synthesize structural health and fails missing_health_verifier before mutation', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-no-structural-health-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const asset = pluginTar();
  const signed = signedAsset(asset);
  const fetchImpl = async (url) => {
    if (url.endsWith('/releases/latest')) return response(200, {
      tag_name: 'v1.2.3', draft: false, prerelease: false,
      assets: [
        { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/plugin' },
        { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
        { name: 'SHA256SUMS.sig', browser_download_url: 'https://downloads.example.test/sig' },
      ],
    });
    if (url.endsWith('/git/ref/tags/v1.2.3')) return commitFetchResponse('v1.2.3');
    if (url.endsWith('/sums')) return response(200, signed.sumsText);
    if (url.endsWith('/sig')) return response(200, signed.sigText);
    if (url.endsWith('/plugin')) return response(200, asset);
    return response(404, {});
  };
  await assert.rejects(() => applyRemotePluginUpdate({
    targetDir: pluginDir,
    stateDir: path.join(tmp, 'state'),
    fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    binaryPaths: [binaryPath],
    attestationRunner: () => fullAttestationFor(asset),
  }), expectCode('missing_health_verifier'));
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
});

test('transaction accepts only health.ok === true and treats false/null/undefined/empty as failures with rollback', async (t) => {
  for (const result of [false, null, undefined, {}, { ok: false }, { ok: 'true' }, 'ok', 0]) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-strict-health-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const { pluginDir, binaryPath } = writeOldCluster(tmp);
    const stateDir = path.join(tmp, 'state');
    await assert.rejects(() => executeClusterTransaction({
      stateDir,
      pluginDir,
      binaryPaths: [binaryPath],
      release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
      applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
      applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
      verifyHealth(ctx) {
        if (ctx?.rollback) return { ok: true };
        return result;
      },
    }), expectCode('health_check_failed'), `health result ${JSON.stringify(result)}`);
    assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');
    assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
  }
});

test('rollback and recovery run health and manifest postchecks before rolled_back and mark failed/degraded on health failure', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-rollback-health-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth(ctx) {
      if (ctx?.rollback) return { ok: false, message: 'restored generation unhealthy' };
      return { ok: false, message: 'new generation unhealthy' };
    },
  }), (error) => error?.code === 'health_check_failed' || /restored generation unhealthy|Failed to roll back/i.test(error?.message || '') || (Array.isArray(error?.errors) && error.errors.some((item) => item?.code === 'health_check_failed')));
  const failedJournal = JSON.parse(fs.readFileSync(path.join(stateDir, 'transaction.json'), 'utf8'));
  assert.equal(failedJournal.phase, 'failed');
  assert.equal(failedJournal.degraded, true);
  assert.equal(failedJournal.rollbackErrors?.length > 0, true);
  assert.notEqual(loadReleaseState(path.join(stateDir, 'release-state.json')).pendingTransaction, null);

  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-recovery-health-'));
  t.after(() => fs.rmSync(tmp2, { recursive: true, force: true }));
  const second = writeOldCluster(tmp2);
  const state2 = path.join(tmp2, 'state');
  await executeClusterTransaction({
    stateDir: state2,
    pluginDir: second.pluginDir,
    binaryPaths: [second.binaryPath],
    allowedPluginRoots: [path.dirname(second.pluginDir)],
    allowedBinaryRoots: [path.dirname(second.binaryPath)],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(second.binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(second.pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  const journalFile = path.join(state2, 'transaction.json');
  const journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  journal.phase = 'committing';
  fs.writeFileSync(journalFile, JSON.stringify(journal));
  await assert.rejects(() => recoverIncompleteTransaction({
    stateDir: state2,
    pluginDir: second.pluginDir,
    binaryPaths: [second.binaryPath],
    allowedPluginRoots: [path.dirname(second.pluginDir)],
    allowedBinaryRoots: [path.dirname(second.binaryPath)],
    verifyHealth(ctx) {
      if (ctx?.rollback) return { ok: false, message: 'recovered generation unhealthy' };
      return { ok: true };
    },
  }), (error) => error?.code === 'health_check_failed' || /recovered generation unhealthy|Failed to recover/i.test(error?.message || ''));
  const recoveredJournal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  assert.equal(recoveredJournal.phase, 'failed');
  assert.equal(recoveredJournal.degraded, true);
});

test('recovery validates authorization before pre-snapshot writes and rejects binary snapshot pointer tampering', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-pre-snapshot-containment-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    verifyCandidate() { throw new Error('stop before snapshot'); },
    verifyHealth() { return { ok: true }; },
  }), /stop before snapshot/);
  const journalFile = path.join(stateDir, 'transaction.json');
  const journal = JSON.parse(fs.readFileSync(journalFile, 'utf8'));
  const outside = path.join(tmp, 'outside-release-state.json');
  fs.writeFileSync(outside, 'OUTSIDE-SENTINEL\n');
  journal.releaseStateFile = outside;
  journal.phase = 'checked';
  fs.writeFileSync(journalFile, JSON.stringify(journal));
  await assert.rejects(() => recoverIncompleteTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    verifyHealth() { return { ok: true }; },
  }), expectCode('uncontained_journal_path'));
  assert.equal(fs.readFileSync(outside, 'utf8'), 'OUTSIDE-SENTINEL\n');

  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-binary-snapshot-pointer-'));
  t.after(() => fs.rmSync(tmp2, { recursive: true, force: true }));
  const second = writeOldCluster(tmp2);
  const state2 = path.join(tmp2, 'state');
  await executeClusterTransaction({
    stateDir: state2,
    pluginDir: second.pluginDir,
    binaryPaths: [second.binaryPath],
    allowedPluginRoots: [path.dirname(second.pluginDir)],
    allowedBinaryRoots: [path.dirname(second.binaryPath)],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(second.binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(second.pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  const jf = path.join(state2, 'transaction.json');
  const tampered = JSON.parse(fs.readFileSync(jf, 'utf8'));
  tampered.phase = 'committing';
  const pluginSnap = path.join(tampered.snapshotDir, 'plugin', 'plugin.json');
  const pluginDigest = sha256(fs.readFileSync(pluginSnap));
  const binaryEntry = tampered.snapshotManifest.entries.find((entry) => entry.kind === 'binary');
  binaryEntry.sha256 = pluginDigest;
  binaryEntry.size = fs.statSync(pluginSnap).size;
  tampered.snapshotManifestSha256 = sha256(Buffer.from(JSON.stringify(tampered.snapshotManifest)));
  tampered.binaries[0].snapshot = pluginSnap;
  fs.writeFileSync(jf, JSON.stringify(tampered));
  await assert.rejects(() => recoverIncompleteTransaction({
    stateDir: state2,
    pluginDir: second.pluginDir,
    binaryPaths: [second.binaryPath],
    allowedPluginRoots: [path.dirname(second.pluginDir)],
    allowedBinaryRoots: [path.dirname(second.binaryPath)],
    verifyHealth() { return { ok: true }; },
  }), expectCode('uncontained_journal_path'));
  assert.equal(fs.readFileSync(second.binaryPath, 'utf8'), 'new binary\n');
});

test('lock honors process identity, reclaims recycled-pid stale locks, and rejects concurrent takeover races', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-lock-identity-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(stateDir, 'update.lock'), JSON.stringify({
    schemaVersion: 1,
    pid: process.pid,
    txId: 'recycled-old',
    processStartMs: 1,
    processStartToken: 'old-token',
    bootId: 'old-boot',
  }));
  const result = await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [path.dirname(binaryPath)],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(result.status, 'ready');

  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-lock-race-'));
  t.after(() => fs.rmSync(tmp2, { recursive: true, force: true }));
  const second = writeOldCluster(tmp2);
  const state2 = path.join(tmp2, 'state');
  fs.mkdirSync(state2, { recursive: true });
  const lockPath = path.join(state2, 'update.lock');
  fs.writeFileSync(lockPath, JSON.stringify({
    schemaVersion: 1,
    pid: 1073741824,
    txId: 'dead-stale',
    processStartMs: 1,
    processStartToken: 'dead-token',
    bootId: 'dead-boot',
  }));
  const { acquireUpdateLock, releaseUpdateLock } = await import('./lib/cluster-transaction.mjs');
  assert.equal(typeof acquireUpdateLock, 'function');
  let contenderAcquired = false;
  const contenderToken = 'contender-a';
  let observed;
  assert.throws(() => {
    observed = acquireUpdateLock(state2, contenderToken, {
      onStaleLockObserved() {
        if (contenderAcquired) return;
        contenderAcquired = true;
        // Simulate another contender atomically replacing the stale lock with a live lock
        // after this contender read the stale record but before it takes over.
        fs.unlinkSync(lockPath);
        fs.writeFileSync(lockPath, JSON.stringify({
          schemaVersion: 1,
          pid: process.pid,
          txId: 'live-contender',
          processStartMs: Date.now(),
          processStartToken: 'live-token',
          bootId: 'live-boot',
        }));
      },
    });
  }, expectCode('update_locked'));
  assert.equal(observed, undefined);
  const record = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  assert.equal(record.txId, 'live-contender');
  assert.equal(contenderAcquired, true);
  assert.equal(releaseUpdateLock(state2, contenderToken), false);
  assert.equal(fs.existsSync(lockPath), true);
  fs.unlinkSync(lockPath);
});

test('attestation requires full 40-hex commit binding from verified certificate fields and rejects short/branch/top-level commit claims', () => {
  const digest = 'a'.repeat(64);
  const baseClaims = {
    verificationResult: {
      statement: { subject: [{ digest: { sha256: digest } }] },
      signature: { certificate: {
        githubWorkflowRef: `${REPO}/.github/workflows/release.yml@refs/tags/v1.2.3`,
        githubWorkflowSha: FULL_COMMIT,
        sourceRepositoryDigest: FULL_COMMIT,
        sourceRepositoryOwner: 'SUGirlBae',
        sourceRepositoryName: 'PeerPact',
      } },
    },
    repository: REPO,
  };
  const options = {
    assetPath: 'C:\\release\\peerpact-plugin.tar.gz',
    repo: REPO,
    expectedTag: 'v1.2.3',
    expectedDigest: digest,
    expectedCommit: FULL_COMMIT,
    runner: () => JSON.stringify([baseClaims]),
  };
  assert.equal(verifyGhAttestation(options).verified, true);
  assert.throws(() => verifyGhAttestation({ ...options, expectedCommit: 'abc123' }), expectCode('attestation_commit_invalid'));
  assert.throws(() => verifyGhAttestation({ ...options, expectedCommit: 'main' }), expectCode('attestation_commit_invalid'));
  assert.throws(() => verifyGhAttestation({ ...options, expectedCommit: undefined, requireCommit: true }), expectCode('attestation_commit_invalid'));
  assert.equal(verifyGhAttestation({ ...options, expectedCommit: undefined }).verified, true);

  const withClaimCommitOnly = structuredClone(baseClaims);
  delete withClaimCommitOnly.verificationResult.signature.certificate.sourceRepositoryDigest;
  delete withClaimCommitOnly.verificationResult.signature.certificate.githubWorkflowSha;
  withClaimCommitOnly.commit = FULL_COMMIT;
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => JSON.stringify([withClaimCommitOnly]) }), expectCode('attestation_identity_mismatch'));

  const shortCommit = structuredClone(baseClaims);
  shortCommit.verificationResult.signature.certificate.sourceRepositoryDigest = FULL_COMMIT.slice(0, 7);
  shortCommit.verificationResult.signature.certificate.githubWorkflowSha = FULL_COMMIT.slice(0, 7);
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => JSON.stringify([shortCommit]) }), expectCode('attestation_identity_mismatch'));

  const wrongCommit = structuredClone(baseClaims);
  wrongCommit.verificationResult.signature.certificate.sourceRepositoryDigest = OTHER_COMMIT;
  wrongCommit.verificationResult.signature.certificate.githubWorkflowSha = OTHER_COMMIT;
  assert.throws(() => verifyGhAttestation({ ...options, runner: () => JSON.stringify([wrongCommit]) }), expectCode('attestation_identity_mismatch'));

  const buildSignerOnly = structuredClone(baseClaims);
  delete buildSignerOnly.verificationResult.signature.certificate.sourceRepositoryDigest;
  delete buildSignerOnly.verificationResult.signature.certificate.githubWorkflowSha;
  buildSignerOnly.verificationResult.signature.certificate.buildSignerDigest = FULL_COMMIT;
  assert.equal(verifyGhAttestation({ ...options, runner: () => JSON.stringify([buildSignerOnly]) }).verified, true);
});

test('remote updater resolves immutable full40 tag commit via git refs and annotated deref, and rejects branch/short metadata', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-tag-ref-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const asset = pluginTar();
  const signed = signedAsset(asset);
  const tagObject = '1234567890abcdef1234567890abcdef12345678';
  const calls = [];
  const makeFetch = (refResponse, tagResponse = null) => async (url) => {
    calls.push(url);
    if (url.endsWith('/releases/latest')) return response(200, {
      tag_name: 'v1.2.3', draft: false, prerelease: false, target_commitish: 'main',
      assets: [
        { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/plugin' },
        { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
        { name: 'SHA256SUMS.sig', browser_download_url: 'https://downloads.example.test/sig' },
      ],
    });
    if (url.endsWith('/git/ref/tags/v1.2.3')) return refResponse;
    if (tagResponse && url.endsWith(`/git/tags/${tagObject}`)) return tagResponse;
    if (url.endsWith('/sums')) return response(200, signed.sumsText);
    if (url.endsWith('/sig')) return response(200, signed.sigText);
    if (url.endsWith('/plugin')) return response(200, asset);
    return response(404, {});
  };
  const annotatedFetch = makeFetch(
    response(200, { ref: 'refs/tags/v1.2.3', object: { type: 'tag', sha: tagObject } }),
    response(200, { sha: tagObject, object: { type: 'commit', sha: FULL_COMMIT } }),
  );
  const result = await applyRemotePluginUpdate({
    targetDir: pluginDir,
    stateDir: path.join(tmp, 'state'),
    fetchImpl: annotatedFetch,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    binaryPaths: [binaryPath],
    attestationRunner: () => fullAttestationFor(asset),
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(result.status, 'ready');
  assert.equal(result.version, 'v1.2.3');
  assert.equal(calls.some((url) => url.endsWith('/git/ref/tags/v1.2.3')), true);
  assert.equal(calls.some((url) => url.endsWith(`/git/tags/${tagObject}`)), true);
  const state = loadReleaseState(path.join(tmp, 'state', 'release-state.json'));
  assert.equal(state.lastKnownGood.commit, FULL_COMMIT);

  const branchFetch = makeFetch(response(200, { ref: 'refs/heads/main', object: { type: 'commit', sha: 'main' } }));
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: branchFetch,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    attestationRunner: () => fullAttestationFor(asset),
  }), expectCode('release_commit_unresolved'));

  const shortFetch = makeFetch(response(200, { ref: 'refs/tags/v1.2.3', object: { type: 'commit', sha: 'abc123' } }));
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl: shortFetch,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    attestationRunner: () => fullAttestationFor(asset),
  }), expectCode('release_commit_unresolved'));
});

test('archive total extracted bytes use maxUncompressedBytes rather than compressed maxArchiveBytes', async (t) => {
  const asset = buildTarGz([
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'plugin/scripts/runtime.mjs', data: 'x'.repeat(2000) },
  ]);
  assert.equal(asset.length < 400, true);
  const signed = signedAsset(asset);
  const fetchImpl = async (url) => {
    if (url.endsWith('/releases/latest')) return response(200, {
      tag_name: 'v1.2.3', draft: false, prerelease: false,
      assets: [
        { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/plugin' },
        { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
        { name: 'SHA256SUMS.sig', browser_download_url: 'https://downloads.example.test/sig' },
      ],
    });
    if (url.endsWith('/git/ref/tags/v1.2.3')) return commitFetchResponse('v1.2.3');
    if (url.endsWith('/sums')) return response(200, signed.sumsText);
    if (url.endsWith('/sig')) return response(200, signed.sigText);
    if (url.endsWith('/plugin')) return response(200, asset);
    return response(404, {});
  };
  const staged = await resolveRemotePluginSource({
    fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
    maxArchiveBytes: 400,
    maxUncompressedBytes: 5120,
    attestationRunner: () => fullAttestationFor(asset),
  });
  try {
    assert.equal(fs.readFileSync(path.join(staged.sourceDir, 'scripts', 'runtime.mjs'), 'utf8').length, 2000);
  } finally {
    staged.cleanup();
  }
});

test('parallel release downloads abort sibling requests on any failure', async () => {
  const asset = pluginTar();
  const signed = signedAsset(asset);
  const signals = [];
  const abortObserved = [];
  const fetchImpl = async (url, init = {}) => {
    if (url.endsWith('/releases/latest')) return response(200, {
      tag_name: 'v1.2.3', draft: false, prerelease: false,
      assets: [
        { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/plugin' },
        { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
        { name: 'SHA256SUMS.sig', browser_download_url: 'https://downloads.example.test/sig' },
      ],
    });
    if (url.endsWith('/git/ref/tags/v1.2.3')) return commitFetchResponse('v1.2.3');
    if (url.endsWith('/sums')) {
      signals.push(init.signal);
      return response(200, signed.sumsText);
    }
    if (url.endsWith('/sig')) {
      signals.push(init.signal);
      throw new Error('sig download failed');
    }
    if (url.endsWith('/plugin')) {
      signals.push(init.signal);
      return new Promise((resolve) => {
        const timer = setTimeout(() => resolve(response(500, {})), 200);
        init.signal?.addEventListener('abort', () => {
          abortObserved.push('plugin');
          clearTimeout(timer);
          resolve(response(499, {}));
        }, { once: true });
      });
    }
    return response(404, {});
  };
  await assert.rejects(() => resolveRemotePluginSource({
    fetchImpl,
    publicKeyPem: PUBLIC_KEY_PEM,
    env: {},
    repo: REPO,
  }), /sig download failed|abort/i);
  assert.equal(signals.length >= 3, true);
  assert.equal(signals.some((signal) => signal?.aborted === true), true);
  assert.equal(abortObserved.includes('plugin'), true);
});

test('transaction advances lastKnownGood with full provenance manifest fields', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-lkg-provenance-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    channel: 'stable',
    attestationRef: { verified: true, repo: REPO, tag: 'v1.2.3', digest: 'a'.repeat(64), workflow: `${REPO}/.github/workflows/release.yml` },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  });
  const state = loadReleaseState(path.join(stateDir, 'release-state.json'));
  const lkg = state.lastKnownGood;
  for (const field of ['tag', 'version', 'commit', 'digest', 'channel', 'platform', 'arch', 'txId', 'verifiedAt', 'attestationRef', 'binaryManifest', 'pluginManifest']) {
    assert.equal(Object.hasOwn(lkg, field), true, `missing LKG field ${field}`);
  }
  assert.equal(lkg.tag, 'v1.2.3');
  assert.equal(lkg.commit, FULL_COMMIT);
  assert.equal(lkg.channel, 'stable');
  assert.equal(lkg.platform, process.platform);
  assert.equal(lkg.arch, process.arch);
  assert.equal(Array.isArray(lkg.binaryManifest.entries), true);
  assert.equal(lkg.binaryManifest.entries.some((entry) => entry.path.endsWith('peerpact-node.exe') || entry.path.endsWith('peerpact-node')), true);
  assert.equal(Array.isArray(lkg.pluginManifest.entries), true);
  assert.equal(lkg.pluginManifest.entries.some((entry) => entry.path === 'scripts/runtime.mjs'), true);
  assert.match(lkg.binaryManifest.sha256, /^[a-f0-9]{64}$/);
  assert.match(lkg.pluginManifest.sha256, /^[a-f0-9]{64}$/);
});


test('real 8-line release SHA256SUMS matches the published allowlist and verifies trust', () => {
  const entries = [
    'peerpact-darwin-arm64.tar.gz',
    'peerpact-darwin-x86_64.tar.gz',
    'peerpact-linux-aarch64.tar.gz',
    'peerpact-linux-x86_64.tar.gz',
    'peerpact-plugin.tar.gz',
    'peerpact-windows-x86_64.zip',
    'get.sh',
    'get.ps1',
  ];
  const asset = Buffer.from('real plugin archive bytes');
  const sumsText = `${entries.map((name, index) => `${index === 4 ? sha256(asset) : `${index + 1}`.repeat(64).slice(0, 64)}  ${name}`).join('\n')}\n`;
  const sigText = signedEnvelope(sumsText);
  const verified = verifyReleaseTrust({
    sumsText,
    sigText,
    asset,
    assetName: 'peerpact-plugin.tar.gz',
    repo: REPO,
    tag: 'v1.2.3',
    publicKeyPem: PUBLIC_KEY_PEM,
  });
  assert.equal(verified.ok, true);
  assert.throws(() => verifyReleaseTrust({
    sumsText,
    sigText,
    asset,
    assetName: 'peerpact-darwin-aarch64.tar.gz',
    repo: REPO,
    tag: 'v1.2.3',
    publicKeyPem: PUBLIC_KEY_PEM,
  }), expectCode('asset_not_allowed'));
});

test('boot identity from two real processes never steals a live lock', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-two-process-lock-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { spawnSync } = await import('node:child_process');
  const libUrl = pathToFileURL(path.join(SCRIPTS_DIR, 'lib', 'cluster-transaction.mjs')).href;
  const script = `
    import { acquireUpdateLock, releaseUpdateLock } from ${JSON.stringify(libUrl)};
    const stateDir = process.argv[1];
    const tx = process.argv[2];
    try {
      acquireUpdateLock(stateDir, tx);
      process.stdout.write('ACQUIRED\\n');
      setTimeout(() => { releaseUpdateLock(stateDir, tx); process.exit(0); }, 1200);
    } catch (error) {
      process.stdout.write('LOCKED:' + error.code + '\\n');
      process.exit(0);
    }
  `;
  const first = spawn(process.execPath, ['--input-type=module', '-e', script, tmp, 'holder-a'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let firstOut = '';
  await new Promise((resolve, reject) => {
    first.stdout.on('data', (chunk) => {
      firstOut += chunk.toString('utf8');
      if (firstOut.includes('ACQUIRED')) resolve();
    });
    first.on('exit', () => resolve());
    first.on('error', reject);
    setTimeout(() => resolve(), 2000);
  });
  assert.match(firstOut, /ACQUIRED/);
  const second = spawnSync(process.execPath, ['--input-type=module', '-e', script, tmp, 'holder-b'], { encoding: 'utf8', timeout: 5000 });
  assert.equal(second.status, 0, second.stderr);
  assert.match(second.stdout, /LOCKED:update_locked/);
  try { first.kill(); } catch { /* already exited */ }
});

test('public-installer-shaped release-state path is authorized only beside plugin roots or under stateDir', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-installer-state-path-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const pluginRoot = path.join(tmp, 'home', '.gemini', 'config', 'plugins');
  const pluginDir = path.join(pluginRoot, 'peerpact');
  const stateDir = path.join(binDir, '.peerpact-tx');
  const releaseStateFile = path.join(binDir, '.peerpact-release.json');
  fs.mkdirSync(path.join(pluginDir, 'scripts'), { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  const nodeBin = path.join(binDir, process.platform === 'win32' ? 'peerpact-node.exe' : 'peerpact-node');
  fs.writeFileSync(nodeBin, 'node binary');
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'stable plugin');
  const sentinel = path.join(tmp, 'outside-state.json');
  fs.writeFileSync(sentinel, 'outside sentinel');
  const txId = '23456789-1234-1234-1234-123456789abc';
  const snapshotDir = path.join(stateDir, 'lkg', txId);
  fs.mkdirSync(path.join(snapshotDir, 'plugin', 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(snapshotDir, 'binaries'), { recursive: true });
  fs.writeFileSync(path.join(snapshotDir, 'plugin', 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(snapshotDir, 'plugin', 'scripts', 'runtime.mjs'), 'stable plugin');
  fs.writeFileSync(path.join(snapshotDir, 'binaries', path.basename(nodeBin)), 'node binary');
  fs.writeFileSync(path.join(snapshotDir, 'release-state.json'), JSON.stringify({ ...loadReleaseState(releaseStateFile), channel: 'beta' }));
  const installerManifest = {};
  for (const file of walkDir(snapshotDir)) installerManifest[file.rel] = sha256(fs.readFileSync(file.full));
  const makeJournal = (targetState) => ({
    schemaVersion: 1,
    txId,
    phase: 'committing',
    stateDir,
    pluginDir,
    binaries: [{ path: nodeBin, existed: true, snapshot: path.join(snapshotDir, 'binaries', path.basename(nodeBin)) }],
    snapshotDir,
    snapshotManifest: installerManifest,
    snapshotManifestSha256: sha256(Buffer.from(JSON.stringify(installerManifest))),
    pluginExisted: true,
    stateExisted: true,
    history: [{ phase: 'committing' }],
    releaseStateFile: targetState,
    allowedPluginRoots: [pluginRoot],
    allowedBinaryRoots: [binDir],
    allowedBinaryPaths: [nodeBin],
  });
  const journalFile = path.join(stateDir, 'transaction.json');
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(journalFile, JSON.stringify(makeJournal(releaseStateFile)));
  await recoverIncompleteTransaction({
    stateDir,
    allowedPluginRoots: [pluginRoot],
    allowedBinaryRoots: [binDir],
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(JSON.parse(fs.readFileSync(releaseStateFile, 'utf8')).channel, 'beta');

  fs.writeFileSync(journalFile, JSON.stringify(makeJournal(sentinel)));
  await assert.rejects(() => recoverIncompleteTransaction({
    stateDir,
    allowedPluginRoots: [pluginRoot],
    allowedBinaryRoots: [binDir],
    verifyHealth() { return { ok: true }; },
  }), expectCode('uncontained_journal_path'));
  assert.equal(fs.readFileSync(sentinel, 'utf8'), 'outside sentinel');
});

test('bootId epoch tolerance accepts same-boot records differing by milliseconds', async (t) => {
  const { acquireUpdateLock, bootIdentityMatches } = await import('./lib/cluster-transaction.mjs');
  const kernelUuid = '01234567-89ab-cdef-0123-456789abcdef';
  const epoch = Date.now() - os.uptime() * 1000;
  assert.equal(bootIdentityMatches(
    { bootId: `epoch:${Math.round(epoch + 15)}`, bootEpochMs: epoch + 15 },
    { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch },
  ), true);
  assert.equal(bootIdentityMatches(
    { bootId: `epoch:${Math.round(epoch + 120_000)}`, bootEpochMs: epoch + 120_000 },
    { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch },
  ), false);
  assert.equal(bootIdentityMatches(
    { bootId: kernelUuid },
    { bootId: kernelUuid, bootEpochMs: null },
  ), true);
  assert.equal(bootIdentityMatches(
    { bootId: 'fedcba98-7654-3210-fedc-ba9876543210' },
    { bootId: kernelUuid, bootEpochMs: null },
  ), false);
  assert.equal(bootIdentityMatches(
    { bootId: kernelUuid },
    { bootId: `epoch:${Math.round(epoch)}`, bootEpochMs: epoch },
  ), false);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-boot-tolerance-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 4000)'], { stdio: 'ignore' });
  t.after(() => { try { child.kill(); } catch { /* exited */ } });
  const stateDir = path.join(tmp, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  let kernelBootId = null;
  try {
    const raw = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    if (/^[a-f0-9-]{16,64}$/i.test(raw)) kernelBootId = raw;
  } catch {
    kernelBootId = null;
  }
  fs.writeFileSync(path.join(stateDir, 'update.lock'), JSON.stringify({
    schemaVersion: 1,
    pid: child.pid,
    txId: 'boot-diff',
    processStartMs: Date.now() - 500,
    processStartToken: 'other-token',
    bootId: kernelBootId ?? `epoch:${Math.round(epoch + 15)}`,
    bootEpochMs: kernelBootId ? null : epoch + 15,
  }));
  assert.throws(() => acquireUpdateLock(stateDir, 'contender'), expectCode('update_locked'));
});

test('recoverIncompleteTransaction with only stateDir approves a public-installer-shaped journal safely', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-installer-journal-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const pluginDir = path.join(tmp, 'home', '.gemini', 'config', 'plugins', 'peerpact');
  const stateDir = path.join(binDir, '.peerpact-tx');
  const releaseStateFile = path.join(binDir, '.peerpact-release.json');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(path.join(pluginDir, 'scripts'), { recursive: true });
  const nodeBin = path.join(binDir, process.platform === 'win32' ? 'peerpact-node.exe' : 'peerpact-node');
  const relayBin = path.join(binDir, process.platform === 'win32' ? 'peerpact-relay.exe' : 'peerpact-relay');
  fs.writeFileSync(nodeBin, 'old node\n');
  fs.writeFileSync(relayBin, 'old relay\n');
  fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'old plugin\n');
  fs.writeFileSync(releaseStateFile, JSON.stringify({
    schemaVersion: 1, channel: 'stable', installedTag: null, installedVersion: null,
    installedCommit: null, installedDigest: null, lastKnownGood: null,
    pendingTransaction: null, allowDowngrade: false, updatedAt: null,
  }));
  const txId = '12345678-1234-1234-1234-123456789abc';
  const snapshotDir = path.join(stateDir, 'lkg', txId);
  fs.mkdirSync(path.join(snapshotDir, 'plugin', 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(snapshotDir, 'binaries'), { recursive: true });
  fs.writeFileSync(path.join(snapshotDir, 'plugin', 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(snapshotDir, 'plugin', 'scripts', 'runtime.mjs'), 'old plugin\n');
  fs.writeFileSync(path.join(snapshotDir, 'binaries', path.basename(nodeBin)), 'old node\n');
  fs.writeFileSync(path.join(snapshotDir, 'binaries', path.basename(relayBin)), 'old relay\n');
  fs.writeFileSync(path.join(snapshotDir, 'release-state.json'), fs.readFileSync(releaseStateFile));
  const manifest = {};
  for (const file of walkDir(snapshotDir)) manifest[file.rel] = sha256(fs.readFileSync(file.full));
  fs.writeFileSync(path.join(stateDir, 'transaction.json'), JSON.stringify({
    schemaVersion: 1,
    txId,
    phase: 'committing',
    stateDir,
    pluginDir,
    binaries: [
      { path: nodeBin, existed: true, snapshot: path.join(snapshotDir, 'binaries', path.basename(nodeBin)) },
      { path: relayBin, existed: true, snapshot: path.join(snapshotDir, 'binaries', path.basename(relayBin)) },
    ],
    snapshotDir,
    snapshotManifest: manifest,
    snapshotManifestSha256: sha256(Buffer.from(JSON.stringify(manifest))),
    pluginExisted: true,
    stateExisted: true,
    history: [{ phase: 'committing' }],
    releaseStateFile,
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [binDir],
    allowedBinaryPaths: [nodeBin, relayBin],
  }));
  fs.writeFileSync(nodeBin, 'new node\n');
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n');
  const recovered = await recoverIncompleteTransaction({
    stateDir,
    allowedPluginRoots: [path.dirname(pluginDir)],
    allowedBinaryRoots: [binDir],
    verifyHealth() { return { ok: true }; },
  });
  assert.equal(recovered.status, 'rolled_back');
  assert.equal(fs.readFileSync(nodeBin, 'utf8'), 'old node\n');
  assert.equal(fs.readFileSync(relayBin, 'utf8'), 'old relay\n');
  assert.equal(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'utf8'), 'old plugin\n');
});

function walkDir(root, relPrefix = '') {
  const out = [];
  for (const name of fs.readdirSync(root).sort()) {
    const full = path.join(root, name);
    const rel = relPrefix ? `${relPrefix}/${name}` : name;
    if (fs.statSync(full).isDirectory()) out.push(...walkDir(full, rel));
    else out.push({ rel, full });
  }
  return out;
}

test('LKG pluginManifest hashes the post-apply plugin tree, not the pre-apply snapshot', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-lkg-postapply-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  await executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'NEW-PLUGIN-BYTES\n'); },
    verifyHealth() { return { ok: true }; },
  });
  const state = loadReleaseState(path.join(stateDir, 'release-state.json'));
  const liveDigest = sha256(fs.readFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs')));
  const oldDigest = sha256(Buffer.from('old plugin\n'));
  const entry = state.lastKnownGood.pluginManifest.entries.find((item) => item.path === 'scripts/runtime.mjs');
  assert.equal(entry.sha256, liveDigest);
  assert.notEqual(entry.sha256, oldDigest);
});

test('transaction rejects bare true health and missing manifest before commit', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-strict-true-health-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const { pluginDir, binaryPath } = writeOldCluster(tmp);
  const stateDir = path.join(tmp, 'state');
  await assert.rejects(() => executeClusterTransaction({
    stateDir,
    pluginDir,
    binaryPaths: [binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return true; },
  }), (error) => error?.code === 'health_check_failed' || (Array.isArray(error?.errors) && error.errors.some((item) => item?.code === 'health_check_failed')));
  assert.equal(fs.readFileSync(binaryPath, 'utf8'), 'old binary\n');

  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-missing-manifest-'));
  t.after(() => fs.rmSync(tmp2, { recursive: true, force: true }));
  const second = writeOldCluster(tmp2);
  fs.unlinkSync(path.join(second.pluginDir, 'plugin.json'));
  await assert.rejects(() => executeClusterTransaction({
    stateDir: path.join(tmp2, 'state'),
    pluginDir: second.pluginDir,
    binaryPaths: [second.binaryPath],
    release: { tag: 'v1.2.3', version: '1.2.3', commit: FULL_COMMIT, digest: 'a'.repeat(64) },
    applyBinary() { fs.writeFileSync(second.binaryPath, 'new binary\n'); },
    applyPlugin() { fs.writeFileSync(path.join(second.pluginDir, 'scripts', 'runtime.mjs'), 'new plugin\n'); },
    verifyHealth() { return { ok: true }; },
  }), (error) => error?.code === 'invalid_plugin_manifest' || (Array.isArray(error?.errors) && error.errors.some((item) => item?.code === 'invalid_plugin_manifest')));
});

test('resolveDefaultInstallPaths matches public installer layout and handler honors beta release-state', async (t) => {
  const updater = await import('./updater.mjs');
  assert.equal(typeof updater.resolveDefaultInstallPaths, 'function');
  const posix = updater.resolveDefaultInstallPaths({ HOME: '/home/alice' }, 'linux');
  assert.equal(posix.binDir, path.posix.resolve('/home/alice/.local/bin'));
  assert.equal(posix.stateDir, path.posix.join(posix.binDir, '.peerpact-tx'));
  assert.equal(posix.releaseStateFile, path.posix.join(posix.binDir, '.peerpact-release.json'));
  assert.deepEqual(posix.binaryPaths, [path.posix.join(posix.binDir, 'peerpact-node'), path.posix.join(posix.binDir, 'peerpact-relay')]);
  const win = updater.resolveDefaultInstallPaths({ LOCALAPPDATA: 'C:\\Users\\Alice\\AppData\\Local' }, 'win32');
  assert.equal(win.binDir, 'C:\\Users\\Alice\\AppData\\Local\\PeerPact\\bin');
  assert.equal(win.stateDir, path.win32.join(win.binDir, '.peerpact-tx'));
  assert.equal(win.releaseStateFile, path.win32.join(win.binDir, '.peerpact-release.json'));
  assert.equal(win.binaryPaths[0].endsWith('peerpact-node.exe'), true);
  assert.equal(win.binaryPaths[1].endsWith('peerpact-relay.exe'), true);
  const custom = updater.resolveDefaultInstallPaths({ PEERPACT_BIN_DIR: '/custom/bin', HOME: '/home/alice' }, 'linux');
  assert.equal(custom.stateDir, path.posix.join(path.posix.resolve('/custom/bin'), '.peerpact-tx'));

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-handler-beta-state-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const pluginDir = path.join(tmp, 'home', '.gemini', 'config', 'plugins', 'peerpact');
  const stateFile = path.join(binDir, '.peerpact-release.json');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(pluginDir, { recursive: true });
  saveReleaseState(stateFile, { ...loadReleaseState(stateFile), channel: 'beta', installedVersion: '1.0.0' });
  let seenOptions = null;
  const handler = createPeerUiHandler({
    nodeClient: createNodeClient({ token: 'test-token-0123456789' }),
    env: { HOME: path.join(tmp, 'home'), USERPROFILE: path.join(tmp, 'home'), PEERPACT_BIN_DIR: binDir },
    applyPluginUpdate: () => { throw new Error('Running from an installed plugin copy without a distinct source directory.'); },
    applyRemotePluginUpdate: async (opts) => {
      seenOptions = opts;
      return { status: 'ready', version: '2.0.0', sourceKind: 'github', update: { ok: true } };
    },
  });
  const reply = await handler.handleApi('POST', '/api/actions/update-apply', { mode: 'incremental', dry_run: false });
  assert.equal(reply.status, 200, JSON.stringify(reply.body));
  assert.equal(seenOptions.stateDir, path.join(path.resolve(binDir), '.peerpact-tx'));
  assert.equal(seenOptions.releaseStateFile, path.resolve(stateFile));
  assert.deepEqual(seenOptions.binaryPaths, [
    path.join(path.resolve(binDir), process.platform === 'win32' ? 'peerpact-node.exe' : 'peerpact-node'),
    path.join(path.resolve(binDir), process.platform === 'win32' ? 'peerpact-relay.exe' : 'peerpact-relay'),
  ]);
});

test('external authority verifies signed catalog and plugin without any GitHub requests, rejects replay, tamper and redirects', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-external-authority-'));
  t.after(() => fs.rmSync(tmp,{recursive:true,force:true}));
  const {pluginDir} = writeOldCluster(tmp);
  const stateDir=path.join(tmp,'state');
  const releaseStateFile=path.join(stateDir,'release-state.json');
  const keyFile=path.join(tmp,'public.pem');
  fs.writeFileSync(keyFile,PUBLIC_KEY_PEM);
  saveReleaseState(releaseStateFile,{...loadReleaseState(releaseStateFile),channel:'stable',installedVersion:'1.0.0',installedTag:'v1.0.0',installedCommit:OTHER_COMMIT});
  const tag='v1.2.3', repo='independent/PeerPact';
  const asset=pluginTar();
  const {sumsText,sigText}=signedAsset(asset,'peerpact-plugin.tar.gz',{repo,tag});
  const sha256sumsSha256=sha256(Buffer.from(sumsText));
  const manifestUrl='https://releases.example.test/stable/manifest.json',expiresAtMs=Date.now()+3600000;
  const canonical=`peerpact-external-release-v1\nrepo=${repo}\ntag=${tag}\ncommit=${FULL_COMMIT}\nmanifestUrl=${manifestUrl}\nexpiresAtMs=${expiresAtMs}\nsha256sums=${sha256sumsSha256}\n`;
  const catalog={schemaVersion:1,repo,tag,commit:FULL_COMMIT,manifestUrl,expiresAtMs,sha256sumsSha256,signature:sign(null,Buffer.from(canonical),privateKey).toString('base64')};
  const env={HOME:path.join(tmp,'home'),USERPROFILE:path.join(tmp,'home'),PEERPACT_UPDATE_SOURCE:'external',
    PEERPACT_EXTERNAL_UPDATE_MANIFEST_URL:'https://releases.example.test/stable/manifest.json',
    PEERPACT_EXTERNAL_RELEASE_ID:repo,PEERPACT_EXTERNAL_RELEASE_PUBKEY_FILE:keyFile};
  const defaultPaths=resolveDefaultInstallPaths(env);
  const independentPaths=resolveExternalPluginPaths({env});
  assert.notEqual(defaultPaths.releaseStateFile,independentPaths.releaseStateFile);
  assert.notEqual(defaultPaths.stateDir,independentPaths.stateDir);
  saveReleaseState(defaultPaths.releaseStateFile,{...loadReleaseState(defaultPaths.releaseStateFile),installedVersion:'1.0.0',installedTag:'v1.0.0',installedCommit:OTHER_COMMIT});
  let activeCatalog=catalog, assetBody=asset, redirect=false;
  const calls=[];
  const fetchImpl=async (url,init)=>{
    calls.push(url); assert.equal(init.redirect,'error'); assert.equal(new URL(url).origin,'https://releases.example.test');
    if(url.endsWith('/manifest.json')) return {...response(200,activeCatalog),redirected:redirect,url};
    if(url.endsWith('/SHA256SUMS')) return response(200,sumsText);
    if(url.endsWith('/SHA256SUMS.sig')) return response(200,sigText);
    if(url.endsWith('/peerpact-plugin.tar.gz')) return response(200,assetBody);
    throw new Error('unexpected request');
  };
  const opts={env,stateDir,releaseStateFile,fetchImpl,targetDir:pluginDir,verifyHealth:()=>({ok:true})};
  const baseline=await checkExternalPluginRelease({env,fetchImpl});
  assert.equal(baseline.currentVersion,'1.0.0');
  const report=await checkExternalPluginRelease(opts);
  assert.equal(report.hasUpdate,true);
  assert.equal(calls.length,2);
  await assert.rejects(resolveRemotePluginSource(opts),expectCode('external_catalog_changed'));
  assert.equal(calls.length,3);
  activeCatalog={...catalog,commit:OTHER_COMMIT};
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('external_catalog_signature_invalid'));
  activeCatalog={...catalog,expiresAtMs:Date.now()-1};
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('invalid_external_catalog'));
  activeCatalog={...catalog,manifestUrl:'https://attacker.test/manifest.json'};
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('invalid_external_catalog'));
  activeCatalog={...catalog,asset_url:'https://attacker.test/payload'};
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('invalid_external_catalog'));
  activeCatalog=catalog;redirect=true;
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('external_fetch_failed'));redirect=false;
  assetBody=Buffer.from('modified');
  await assert.rejects(resolveRemotePluginSource({...opts,expectedCatalogDigest:report.catalog.catalogDigest}),expectCode('asset_sha256_mismatch'));
  assetBody=asset;
  const staged=await resolveRemotePluginSource({...opts,expectedCatalogDigest:report.catalog.catalogDigest});
  assert.equal(staged.sourceKind,'external');assert.equal(staged.release.commit,FULL_COMMIT);staged.cleanup();
  const previousFile = fs.readFileSync(path.join(pluginDir,'scripts','runtime.mjs'));
  await assert.rejects(applyRemotePluginUpdate({...opts,expectedCatalogDigest:report.catalog.catalogDigest,verifyHealth:()=>({ok:false,message:'test failed health'})}));
  assert.deepEqual(fs.readFileSync(path.join(pluginDir,'scripts','runtime.mjs')),previousFile);
  assert.equal(loadReleaseState(releaseStateFile).installedVersion,'1.0.0');
  const result=await applyRemotePluginUpdate({...opts,expectedCatalogDigest:report.catalog.catalogDigest});
  assert.equal(result.status,'ready');
  assert.equal(loadReleaseState(releaseStateFile).installedVersion,'1.2.3');
  assert.equal(loadReleaseState(defaultPaths.releaseStateFile).installedVersion,'1.0.0');
  assert.equal((await checkExternalPluginRelease(opts)).hasUpdate,false);
  await assert.rejects(resolveRemotePluginSource({...opts,expectedCatalogDigest:report.catalog.catalogDigest}),expectCode('external_release_replay'));
  const olderTag='v1.1.0';
  const oldCanonical=canonical.replace(`tag=${tag}\n`,`tag=${olderTag}\n`);
  activeCatalog={...catalog,tag:olderTag,signature:sign(null,Buffer.from(oldCanonical),privateKey).toString('base64')};
  await assert.rejects(checkExternalPluginRelease(opts),expectCode('downgrade_blocked'));
  assert.equal(calls.some(u=>u.includes('github')),false);
});

test('external sidecar Check is manual, Apply is guarded by the checked digest, no GitHub fallback', async()=>{
  let checks=0, applies=0;
  const env={PEERPACT_UPDATE_SOURCE:'external'};
  const handler=createPeerUiHandler({env,nodeClient:{hasValidToken:()=>true,getVersion:()=>{throw new Error('GitHub lookup not allowed')}},
    checkExternalPluginRelease:async()=>{checks++;return {catalog:{tag:'v1.2.3',catalogDigest:'signed-id'},currentVersion:'1.0.0',hasUpdate:true}},
    applyRemotePluginUpdate:async opts=>{applies++;assert.equal(opts.expectedCatalogDigest,'signed-id');return {status:'ready',sourceKind:'external',version:'v1.2.3',update:{}}},
  });
  const get=await handler.dispatch({url:'/api/version'});
  assert.equal(get.body.data.has_update,false);assert.equal(checks,0);
  const refused=await handler.dispatch({method:'POST',url:'/api/actions/update-apply',body:'{}'});
  assert.equal(refused.status,409);assert.equal(applies,0);
  const check=await handler.dispatch({method:'POST',url:'/api/actions/version-check',body:'{}'});
  assert.equal(check.body.data.has_update,true);assert.equal(checks,1);
  const applied=await handler.dispatch({method:'POST',url:'/api/actions/update-apply',body:'{}'});
  assert.equal(applied.status,200);assert.equal(applies,1);
  assert.equal((await handler.dispatch({url:'/api/version'})).body.data.has_update,false);
});
