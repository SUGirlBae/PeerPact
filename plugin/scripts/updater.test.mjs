import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import {
  INSTALL_MARKER_NAME,
  applyPluginUpdate,
  resolveRemotePluginSource,
  resolveSourceDir,
} from './updater.mjs';
import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_PLUGIN_DIR = path.resolve(SCRIPTS_DIR, '..');
const INSTALLER_PATH = path.join(SCRIPTS_DIR, 'install-antigravity.mjs');
const MAIN_MJS_PATH = path.join(REPO_PLUGIN_DIR, 'sidecars', 'peer_ui', 'main.mjs');

const MANIFEST = {
  name: 'PeerPact',
  author: 'fixture',
  homepage: 'https://example.test',
  repository: 'https://example.test',
};

function makeSourceTree(baseDir, extraFiles = {}) {
  const src = path.join(baseDir, 'source', 'plugin');
  fs.mkdirSync(path.join(src, 'scripts', 'lib'), { recursive: true });
  fs.mkdirSync(path.join(src, 'skills', 'peerpact'), { recursive: true });
  fs.mkdirSync(path.join(src, 'adapters'), { recursive: true });
  fs.mkdirSync(path.join(src, 'rules'), { recursive: true });
  fs.mkdirSync(path.join(src, 'sidecars', 'peer_ui'), { recursive: true });
  fs.writeFileSync(path.join(src, 'plugin.json'), JSON.stringify(MANIFEST));
  fs.writeFileSync(path.join(src, 'hooks.json'), '{"hooks":{}}\n');
  fs.writeFileSync(path.join(src, 'mcp_config.json'), '{"mcpServers":{}}\n');
  fs.writeFileSync(path.join(src, 'scripts', 'helper.mjs'), 'export const v = 1;\n');
  fs.writeFileSync(path.join(src, 'skills', 'peerpact', 'SKILL.md'), '# PeerPact v1\n');
  fs.writeFileSync(path.join(src, 'adapters', 'registry.json'), '{"adapters":[]}\n');
  fs.writeFileSync(path.join(src, 'rules', 'AGENTS.md'), '# Rules\n');
  fs.writeFileSync(path.join(src, 'sidecars', 'peer_ui', 'index.html'), '<html></html>\n');
  for (const [rel, content] of Object.entries(extraFiles)) {
    const full = path.join(src, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return src;
}

function runInstaller(args, env = {}) {
  return spawnSync(process.execPath, [INSTALLER_PATH, ...args], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 15_000,
  });
}

test('resolveSourceDir follows precedence and fails clearly for installed copy without distinct source', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-updater-src-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const explicitSrc = makeSourceTree(path.join(tmp, 'explicit'));
  const envSrc = makeSourceTree(path.join(tmp, 'from-env'));
  const target = path.join(tmp, 'installed', 'peerpact');

  assert.equal(
    resolveSourceDir(explicitSrc, { env: { PEERPACT_PLUGIN_SOURCE_DIR: envSrc }, targetDir: target }),
    fs.realpathSync(explicitSrc),
  );
  assert.equal(
    resolveSourceDir(undefined, { env: { PEERPACT_PLUGIN_SOURCE_DIR: envSrc }, targetDir: target }),
    fs.realpathSync(envSrc),
  );
  assert.equal(
    resolveSourceDir(undefined, { env: {}, targetDir: target }),
    fs.realpathSync(REPO_PLUGIN_DIR),
  );

  // Simulate running from an installed copy containing `.peerpact-install.json`.
  const installedCopy = makeSourceTree(path.join(tmp, 'detached'));
  fs.writeFileSync(path.join(installedCopy, INSTALL_MARKER_NAME), JSON.stringify({
    version: 1,
    name: 'peerpact',
    mode: 'copy',
    files: {},
  }));
  assert.throws(
    () => resolveSourceDir(undefined, {
      env: {},
      moduleDir: path.join(installedCopy, 'scripts'),
      targetDir: path.join(tmp, 'other-target', 'peerpact'),
    }),
    /installed plugin copy|distinct source directory/i,
  );

  // Self-copy when source === target must fail clearly.
  assert.throws(
    () => resolveSourceDir(explicitSrc, { env: {}, targetDir: explicitSrc }),
    /overlap|identical/i,
  );
});

test('updater refuses symlinked target directories in both incremental and clean modes', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-updater-sym-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const home = path.join(tmp, 'home');
  fs.mkdirSync(home);
  const src = makeSourceTree(tmp);
  const target = path.join(home, 'plugins', 'peerpact');
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.symlinkSync(src, target, process.platform === 'win32' ? 'junction' : 'dir');

  for (const mode of ['incremental', 'clean']) {
    assert.throws(
      () => applyPluginUpdate({ mode, targetDir: target, sourceDir: src, env: { HOME: home, USERPROFILE: home } }),
      /symlink/i,
    );
  }
  assert.equal(fs.lstatSync(target).isSymbolicLink(), true);
  assert.equal(fs.existsSync(path.join(src, INSTALL_MARKER_NAME)), false);
});

test('incremental update updates managed assets, preserves custom user files, supports dry-run, and passes installer check', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-updater-inc-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const home = path.join(tmp, 'home');
  fs.mkdirSync(home);
  const env = { HOME: home, USERPROFILE: home };
  const src = makeSourceTree(tmp);
  const target = path.join(home, 'plugins', 'peerpact');

  const first = applyPluginUpdate({ mode: 'incremental', targetDir: target, sourceDir: src, env });
  assert.equal(first.ok, true);
  assert.equal(first.mode, 'incremental');
  assert.equal(first.dry_run, false);
  assert.ok(first.files_updated.includes('plugin.json'));

  const marker = JSON.parse(fs.readFileSync(path.join(target, INSTALL_MARKER_NAME), 'utf8'));
  assert.equal(marker.version, 1);
  assert.equal(marker.name, 'peerpact');
  assert.equal(marker.mode, 'copy');
  assert.match(marker.files['plugin.json'], /^[a-f0-9]{64}$/);

  // User adds custom files/settings inside targetDir.
  fs.writeFileSync(path.join(target, 'user-custom.json'), '{"keep":true}\n');
  fs.mkdirSync(path.join(target, 'custom-dir'), { recursive: true });
  fs.writeFileSync(path.join(target, 'custom-dir', 'notes.md'), 'keep notes\n');

  // Source updates one file and adds a new file.
  fs.writeFileSync(path.join(src, 'skills', 'peerpact', 'SKILL.md'), '# PeerPact v2\n');
  fs.writeFileSync(path.join(src, 'scripts', 'new-feature.mjs'), 'export const n = 2;\n');

  const dry = applyPluginUpdate({ mode: 'incremental', dryRun: true, targetDir: target, sourceDir: src, env });
  assert.equal(dry.dry_run, true);
  assert.deepEqual(dry.files_updated.sort(), ['scripts/new-feature.mjs', 'skills/peerpact/SKILL.md']);
  assert.equal(fs.readFileSync(path.join(target, 'skills', 'peerpact', 'SKILL.md'), 'utf8'), '# PeerPact v1\n');
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'new-feature.mjs')), false);

  const second = applyPluginUpdate({ mode: 'incremental', targetDir: target, sourceDir: src, env });
  assert.equal(second.dry_run, false);
  assert.equal(second.restart_required, true);
  assert.equal(fs.readFileSync(path.join(target, 'skills', 'peerpact', 'SKILL.md'), 'utf8'), '# PeerPact v2\n');
  assert.equal(fs.readFileSync(path.join(target, 'scripts', 'new-feature.mjs'), 'utf8'), 'export const n = 2;\n');
  assert.equal(fs.readFileSync(path.join(target, 'user-custom.json'), 'utf8'), '{"keep":true}\n');
  assert.equal(fs.readFileSync(path.join(target, 'custom-dir', 'notes.md'), 'utf8'), 'keep notes\n');

  // Verify parity with real repository source via installer --check on a real-source incremental update.
  const realTarget = path.join(home, 'plugins', 'peerpact-real');
  applyPluginUpdate({ mode: 'incremental', targetDir: realTarget, sourceDir: REPO_PLUGIN_DIR, env });
  const checkRes = runInstaller(['--check', '--target', realTarget], env);
  assert.equal(checkRes.status, 0, checkRes.stdout + checkRes.stderr);
});

test('clean reinstall removes stale managed files, preserves sibling dirs and ~/.peerpact, and passes installer check', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-updater-clean-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const home = path.join(tmp, 'home');
  const sibling = path.join(home, 'plugins', 'other-plugin');
  const dataDir = path.join(home, '.peerpact');
  fs.mkdirSync(sibling, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(path.join(sibling, 'keep.txt'), 'sibling intact');
  fs.writeFileSync(path.join(dataDir, 'state.db'), 'sqlite-data');
  const env = { HOME: home, USERPROFILE: home };

  const src = makeSourceTree(tmp, {
    'scripts/stale-helper.mjs': 'export const stale = true;\n',
    'adapters/stale/adapter.mjs': 'export const oldAdapter = true;\n',
  });
  const target = path.join(home, 'plugins', 'peerpact');

  applyPluginUpdate({ mode: 'incremental', targetDir: target, sourceDir: src, env });
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'stale-helper.mjs')), true);

  // Remove stale files from newer source version.
  fs.unlinkSync(path.join(src, 'scripts', 'stale-helper.mjs'));
  fs.rmSync(path.join(src, 'adapters', 'stale'), { recursive: true, force: true });

  const dryClean = applyPluginUpdate({ mode: 'clean', dryRun: true, targetDir: target, sourceDir: src, env });
  assert.equal(dryClean.dry_run, true);
  assert.ok(dryClean.files_removed.includes('scripts/stale-helper.mjs'));
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'stale-helper.mjs')), true);

  const cleanRes = applyPluginUpdate({ mode: 'clean', targetDir: target, sourceDir: src, env });
  assert.equal(cleanRes.ok, true);
  assert.equal(cleanRes.mode, 'clean');
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'stale-helper.mjs')), false);
  assert.equal(fs.existsSync(path.join(target, 'adapters', 'stale', 'adapter.mjs')), false);
  assert.equal(fs.readFileSync(path.join(sibling, 'keep.txt'), 'utf8'), 'sibling intact');
  assert.equal(fs.readFileSync(path.join(dataDir, 'state.db'), 'utf8'), 'sqlite-data');

  const marker = JSON.parse(fs.readFileSync(path.join(target, INSTALL_MARKER_NAME), 'utf8'));
  assert.equal(Object.hasOwn(marker.files, 'scripts/stale-helper.mjs'), false);
  assert.equal(Object.hasOwn(marker.files, 'plugin.json'), true);

  // Verify clean mode refuses unrecognized non-empty directory without .peerpact-install.json when basename != peerpact.
  const unowned = path.join(home, 'plugins', 'unrelated-dir');
  fs.mkdirSync(unowned, { recursive: true });
  fs.writeFileSync(path.join(unowned, 'important.txt'), 'do not wipe');
  assert.throws(
    () => applyPluginUpdate({ mode: 'clean', targetDir: unowned, sourceDir: src, env }),
    /unrecognized|missing \.peerpact-install\.json/i,
  );
  assert.equal(fs.readFileSync(path.join(unowned, 'important.txt'), 'utf8'), 'do not wipe');

  // Verify parity with real repository source via installer --check.
  const realTarget = path.join(home, 'plugins', 'peerpact-clean-real');
  applyPluginUpdate({ mode: 'clean', targetDir: realTarget, sourceDir: REPO_PLUGIN_DIR, env });
  const checkRes = runInstaller(['--check', '--target', realTarget], env);
  assert.equal(checkRes.status, 0, checkRes.stdout + checkRes.stderr);
});

test('node_client, handler, and main.mjs SidecarApp expose all R2-R5 routes and enforce update path gate', async (t) => {
  const SECRET = 'm2-control-token-abcdef0123456789';
  const calls = [];
  const server = http.createServer((req, res) => {
    const auth = req.headers.authorization;
    if (auth !== `Bearer ${SECRET}`) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: { code: 'unauthorized', message: 'bad token' } }));
      return;
    }
    let raw = '';
    req.setEncoding('utf8');
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const body = raw ? JSON.parse(raw) : null;
      calls.push({ method: req.method, url: req.url, body });
      res.setHeader('content-type', 'application/json');
      if (req.url === '/v1/tunnel/status') {
        res.end(JSON.stringify({ ok: true, data: { enabled: true, provider: 'cloudflare', mode: 'quick', effective_url: 'https://abc.trycloudflare.com', has_token: false } }));
      } else if (req.url === '/v1/tunnel/enable') {
        res.end(JSON.stringify({ ok: true, data: { enabled: true, provider: 'cloudflare', mode: body.mode, effective_url: 'https://abc.trycloudflare.com', has_token: Boolean(body.token) } }));
      } else if (req.url === '/v1/tunnel/disable') {
        res.end(JSON.stringify({ ok: true, data: { enabled: false, status: 'stopped' } }));
      } else if (req.url === '/v1/tunnel/tailscale-check') {
        res.end(JSON.stringify({ ok: true, data: { installed: true, running: true, logged_in: true, funnel_ready: true } }));
      } else if (req.url === '/v1/tunnel/tailscale-enable') {
        res.end(JSON.stringify({ ok: true, data: { enabled: true, provider: 'tailscale', tailscale_mode: body.tailscale_mode || 'funnel' } }));
      } else if (req.url === '/v1/node/profile') {
        res.end(JSON.stringify({ ok: true, data: { fingerprint: 'aa11bb22', ai_model: body?.ai_model || 'claude-sonnet-4', adapter: body?.adapter || 'antigravity' } }));
      } else if (req.url === '/v1/auth/export') {
        res.end(JSON.stringify({ ok: true, data: { format: body.format || 'md', card_text: '# card', tunnel_injected: true } }));
      } else if (req.url === '/v1/auth/import') {
        if (body.content === 'bad') {
          res.writeHead(400);
          res.end(JSON.stringify({ ok: false, error: { code: 'invalid_params', message: 'malformed card' } }));
          return;
        }
        res.end(JSON.stringify({ ok: true, data: { imported: true, peer_fp: 'cc33dd44', role: body.role || 'observer' } }));
      } else if (req.url === '/v1/version') {
        res.end(JSON.stringify({ ok: true, data: { current_version: '0.1.0', latest_version: '0.2.0', has_update: true } }));
      } else if (req.url === '/v1/version/check') {
        res.end(JSON.stringify({ ok: true, data: { current_version: '0.1.0', latest_version: '0.2.0', has_update: true } }));
      } else {
        res.writeHead(404);
        res.end(JSON.stringify({ ok: false, error: { code: 'not_found', message: 'unknown' } }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;

  const client = createNodeClient({ port, token: SECRET });
  const ts = await client.tunnelStatus();
  assert.equal(ts.ok, true);
  assert.equal(ts.data.effective_url, 'https://abc.trycloudflare.com');
  assert.equal((await client.tunnelEnable({ mode: 'named', token: 'cf-secret', static_url: 'https://peer.example.test' })).data.has_token, true);
  assert.equal((await client.tunnelDisable()).data.enabled, false);
  assert.equal((await client.tailscaleCheck()).data.funnel_ready, true);
  assert.equal((await client.tailscaleEnable({ tailscale_mode: 'serve' })).data.tailscale_mode, 'serve');
  assert.equal((await client.getNodeProfile()).data.ai_model, 'claude-sonnet-4');
  assert.equal((await client.setNodeProfile({ ai_model: 'gpt-5', adapter: 'codex' })).data.ai_model, 'gpt-5');
  assert.equal((await client.authExport({ format: 'json' })).data.format, 'json');
  assert.equal((await client.authImport({ content: 'valid-card', role: 'collaborator' })).data.role, 'collaborator');
  const badImport = await client.authImport({ content: 'bad' });
  assert.equal(badImport.ok, false);
  assert.equal(badImport.status, 400);
  assert.equal(badImport.error.code, 'invalid_params');
  assert.equal((await client.getVersion()).data.has_update, true);
  assert.equal((await client.checkVersion()).data.has_update, true);

  // Test handler routing and update-apply safety gate.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-handler-upd-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const src = makeSourceTree(tmp);
  const target = path.join(tmp, 'home', 'plugins', 'peerpact');

  const handlerRestricted = createPeerUiHandler({ nodeClient: client, env: {} });
  const denied = await handlerRestricted.dispatch({
    method: 'POST',
    url: '/api/actions/update-apply',
    body: { mode: 'incremental', target_dir: target, source_dir: src },
  });
  assert.equal(denied.status, 403);
  assert.equal(fs.existsSync(target), false);

  const handlerAllowed = createPeerUiHandler({
    nodeClient: client,
    env: { PEERPACT_ALLOW_TEST_UPDATE_PATHS: '1' },
  });
  for (const [method, url, body] of [
    ['GET', '/api/tunnel/status'],
    ['POST', '/api/actions/tunnel-cloudflare', { mode: 'quick' }],
    ['POST', '/api/actions/tunnel-tailscale', { tailscale_mode: 'funnel' }],
    ['POST', '/api/actions/tunnel-disable', {}],
    ['GET', '/api/tunnel/tailscale-check'],
    ['POST', '/api/actions/node-profile', { ai_model: 'claude-sonnet-4' }],
    ['POST', '/api/actions/auth-export', { format: 'md' }],
    ['POST', '/api/actions/auth-import', { content: 'valid' }],
    ['GET', '/api/version'],
    ['POST', '/api/actions/version-check', {}],
  ]) {
    const reply = await handlerAllowed.dispatch({ method, url, body });
    assert.equal(reply.status, 200, `${method} ${url} failed: ${JSON.stringify(reply.body)}`);
    assert.equal(reply.body.ok, true);
    assert.equal(JSON.stringify(reply.body).includes(SECRET), false);
  }

  const updateRes = await handlerAllowed.dispatch({
    method: 'POST',
    url: '/api/actions/update-apply',
    body: { mode: 'clean', target_dir: target, source_dir: src },
  });
  assert.equal(updateRes.status, 200, JSON.stringify(updateRes.body));
  assert.equal(updateRes.body.ok, true);
  assert.equal(updateRes.body.data.mode, 'clean');
  assert.equal(fs.existsSync(path.join(target, 'plugin.json')), true);

  // Verify every required route is explicitly registered in main.mjs SidecarApp.
  const mainSrc = fs.readFileSync(MAIN_MJS_PATH, 'utf8');
  for (const route of [
    '/api/tunnel/status',
    '/api/actions/tunnel-cloudflare',
    '/api/actions/tunnel-tailscale',
    '/api/actions/tunnel-disable',
    '/api/tunnel/tailscale-check',
    '/api/actions/node-profile',
    '/api/actions/auth-export',
    '/api/actions/auth-import',
    '/api/version',
    '/api/actions/version-check',
    '/api/actions/update-apply',
  ]) {
    assert.ok(mainSrc.includes(`'${route}'`), `main.mjs SidecarApp missing route ${route}`);
  }
});

test('node_client sets per-call timeoutMs for tunnel and version operations', async (t) => {
  const SECRET = 'm2-timeout-token-0123456789';
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, data: {} }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const recordedTimeouts = [];
  const origRequest = http.request;
  t.mock.method(http, 'request', (reqOpts, ...args) => {
    const req = origRequest.call(http, reqOpts, ...args);
    const origSetTimeout = req.setTimeout.bind(req);
    req.setTimeout = (ms, cb) => {
      recordedTimeouts.push({ path: reqOpts.path, ms });
      return origSetTimeout(ms, cb);
    };
    return req;
  });

  const client = createNodeClient({ port: server.address().port, token: SECRET });
  await client.tunnelStatus();
  await client.tunnelEnable({ mode: 'quick' });
  await client.tailscaleEnable({ tailscale_mode: 'funnel' });
  await client.tailscaleCheck();
  await client.checkVersion();

  assert.deepEqual(recordedTimeouts, [
    { path: '/v1/tunnel/status', ms: 5_000 },
    { path: '/v1/tunnel/enable', ms: 30_000 },
    { path: '/v1/tunnel/tailscale-enable', ms: 30_000 },
    { path: '/v1/tunnel/tailscale-check', ms: 12_000 },
    { path: '/v1/version/check', ms: 12_000 },
  ]);
});

test('handler update-apply treats null target_dir/source_dir as omitted and rejects non-string values with 400', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-handler-null-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const fakeHome = path.join(tmp, 'home');
  fs.mkdirSync(fakeHome);

  const invoked = [];
  const handler = createPeerUiHandler({
    nodeClient: createNodeClient({ port: 8787, token: 'test-token' }),
    env: { HOME: fakeHome, USERPROFILE: fakeHome },
    applyPluginUpdate: (opts) => {
      invoked.push(opts);
      return { ok: true, mode: opts.mode, dry_run: opts.dryRun, target_dir: opts.targetDir };
    },
  });

  const nullReply = await handler.dispatch({
    method: 'POST',
    url: '/api/actions/update-apply',
    body: { mode: 'incremental', dry_run: true, target_dir: null, source_dir: null },
  });
  assert.equal(nullReply.status, 200, JSON.stringify(nullReply.body));
  assert.equal(invoked.length, 1);
  assert.equal(invoked[0].targetDir, path.join(fakeHome, '.gemini', 'config', 'plugins', 'peerpact'));
  assert.equal(invoked[0].sourceDir, undefined);

  for (const badBody of [
    { mode: 'incremental', target_dir: 123 },
    { mode: 'incremental', target_dir: {} },
    { mode: 'clean', source_dir: ['bad'] },
    { mode: 'clean', source_dir: true },
  ]) {
    const badReply = await handler.dispatch({
      method: 'POST',
      url: '/api/actions/update-apply',
      body: badBody,
    });
    assert.equal(badReply.status, 400, JSON.stringify(badBody));
    assert.equal(badReply.body.ok, false);
    assert.equal(badReply.body.error?.code, 'invalid_params');
  }
  assert.equal(invoked.length, 1);
});

function buildTestTarGz(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = entry.data ? Buffer.from(entry.data) : Buffer.alloc(0);
    const typeflag = entry.type ?? '0';
    let entryName = entry.name;
    let prefix = '';

    if (entry.paxPath) {
      const recBody = `path=${entry.paxPath}\n`;
      let totalLen = Buffer.byteLength(recBody) + 2;
      while (true) {
        const line = `${totalLen} ${recBody}`;
        const actualLen = Buffer.byteLength(line);
        if (actualLen === totalLen) {
          const paxBuf = Buffer.from(line, 'utf8');
          const paxHdr = Buffer.alloc(512);
          paxHdr.write('paxheader', 0, 'utf8');
          paxHdr.write('0000644\0', 100, 'utf8');
          paxHdr.write('0000000\0', 108, 'utf8');
          paxHdr.write('0000000\0', 116, 'utf8');
          paxHdr.write(`${paxBuf.length.toString(8).padStart(11, '0')}\0`, 124, 'utf8');
          paxHdr.write('00000000000\0', 136, 'utf8');
          paxHdr[156] = 'x'.charCodeAt(0);
          paxHdr.write('ustar\0', 257, 'utf8');
          paxHdr.write('00', 263, 'utf8');
          paxHdr.write('        ', 148, 'utf8');
          let sum = 0;
          for (let i = 0; i < 512; i += 1) sum += paxHdr[i];
          paxHdr.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'utf8');
          chunks.push(paxHdr, paxBuf);
          const paxPad = (512 - (paxBuf.length % 512)) % 512;
          if (paxPad) chunks.push(Buffer.alloc(paxPad));
          break;
        }
        totalLen = actualLen;
      }
    }

    if (Buffer.byteLength(entryName) > 100 && !entry.paxPath) {
      const idx = entryName.indexOf('/');
      prefix = entryName.slice(0, idx);
      entryName = entryName.slice(idx + 1);
    }

    const header = Buffer.alloc(512);
    header.write(entryName.slice(0, 100), 0, 'utf8');
    header.write('0000644\0', 100, 'utf8');
    header.write('0000000\0', 108, 'utf8');
    header.write('0000000\0', 116, 'utf8');
    header.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'utf8');
    header.write('00000000000\0', 136, 'utf8');
    header[156] = typeflag.charCodeAt(0);
    if (entry.linkname) header.write(entry.linkname.slice(0, 100), 157, 'utf8');
    header.write('ustar\0', 257, 'utf8');
    header.write('00', 263, 'utf8');
    if (prefix) header.write(prefix.slice(0, 155), 345, 'utf8');
    header.write('        ', 148, 'utf8');
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += header[i];
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'utf8');
    chunks.push(header);
    if (data.length > 0) {
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad));
    }
  }
  chunks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(chunks));
}

function makeResponse(status, body) {
  const buf = Buffer.isBuffer(body)
    ? body
    : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
  return {
    status,
    ok: status >= 200 && status < 300,
    async json() { return JSON.parse(buf.toString('utf8')); },
    async text() { return buf.toString('utf8'); },
    async arrayBuffer() { return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength); },
  };
}

test('resolveRemotePluginSource verifies SHA256 release asset, applies synchronous update, and cleans up staging', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-remote-rel-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const home = path.join(tmp, 'home');
  fs.mkdirSync(home);
  const target = path.join(home, '.gemini', 'config', 'plugins', 'peerpact');
  const env = { HOME: home, USERPROFILE: home };

  const pluginTar = buildTestTarGz([
    { name: 'plugin/', type: '5' },
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'plugin/hooks.json', data: '{"hooks":{"remote":true}}\n' },
    { name: 'plugin/skills/peerpact/SKILL.md', data: '# Remote Release\n' },
  ]);
  const digest = createHash('sha256').update(pluginTar).digest('hex');
  const sums = `${digest}  peerpact-plugin.tar.gz\n${'0'.repeat(64)}  peerpact-linux-x86_64.tar.gz\n`;

  const fetchImpl = async (url) => {
    if (url.endsWith('/releases/latest')) {
      return makeResponse(200, {
        tag_name: 'v0.1.0',
        draft: false,
        prerelease: false,
        assets: [
          { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/peerpact-plugin.tar.gz' },
          { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/SHA256SUMS' },
        ],
      });
    }
    if (url === 'https://downloads.example.test/SHA256SUMS') return makeResponse(200, sums);
    if (url === 'https://downloads.example.test/peerpact-plugin.tar.gz') return makeResponse(200, pluginTar);
    return makeResponse(404, { message: 'Not Found' });
  };

  const staged = await resolveRemotePluginSource({ fetchImpl, env: {} });
  let applyRes;
  try {
    assert.equal(staged.version, 'v0.1.0');
    assert.equal(staged.sourceKind, 'github');
    assert.equal(fs.existsSync(staged.sourceDir), true);
    applyRes = applyPluginUpdate({ mode: 'incremental', targetDir: target, sourceDir: staged.sourceDir, env });
  } finally {
    staged.cleanup();
  }
  assert.equal(fs.existsSync(path.dirname(staged.sourceDir)), false);
  assert.equal(applyRes.ok, true);
  assert.equal(fs.readFileSync(path.join(target, 'skills', 'peerpact', 'SKILL.md'), 'utf8'), '# Remote Release\n');
});

test('resolveRemotePluginSource falls back on 404 to main tarball with PAX paths and skips non-plugin files', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-remote-main-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const mainTar = buildTestTarGz([
    { name: 'PeerPact-main/', type: '5' },
    { name: 'PeerPact-main/README.md', data: '# Ignored repo readme\n' },
    { name: 'PeerPact-main/crates/peerpact-node/src/main.rs', data: 'fn main() {}\n' },
    { name: 'PeerPact-main/plugin/', type: '5' },
    { name: 'PeerPact-main/plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    {
      name: 'PeerPact-main/plugin/sidecars/peer_ui/long.txt',
      paxPath: 'PeerPact-main/plugin/sidecars/peer_ui/nested/deep/file-with-very-long-pax-path-name-exceeding-ustar.txt',
      data: 'pax-ok\n',
    },
  ]);

  const fetchImpl = async (url) => {
    if (url.endsWith('/releases/latest')) return makeResponse(404, { message: 'Not Found' });
    if (url.includes('/releases?per_page=10')) {
      return makeResponse(200, [{ tag_name: 'v0.1.0-rc1', draft: false, prerelease: true, assets: [] }]);
    }
    if (url === 'https://codeload.github.com/SUGirlBae/PeerPact/tar.gz/refs/heads/main') {
      return makeResponse(200, mainTar);
    }
    return makeResponse(404, { message: 'Not Found' });
  };

  const staged = await resolveRemotePluginSource({
    fetchImpl,
    env: { PEERPACT_UPDATE_MANIFEST_URL: 'https://api.github.com/repos/SUGirlBae/PeerPact/releases/latest' },
  });
  try {
    assert.equal(staged.version, 'main');
    assert.equal(staged.sourceKind, 'github-main');
    assert.equal(
      fs.readFileSync(
        path.join(staged.sourceDir, 'sidecars', 'peer_ui', 'nested', 'deep', 'file-with-very-long-pax-path-name-exceeding-ustar.txt'),
        'utf8',
      ),
      'pax-ok\n',
    );
    assert.equal(fs.existsSync(path.join(staged.sourceDir, 'README.md')), false);
    assert.equal(fs.existsSync(path.join(staged.sourceDir, 'crates')), false);
  } finally {
    staged.cleanup();
  }
  assert.equal(fs.existsSync(staged.sourceDir), false);
});

test('resolveRemotePluginSource rejects checksum mismatch, symlinks, path traversal, offline flag, and HTTP 500', async () => {
  await assert.rejects(
    () => resolveRemotePluginSource({ env: { PEERPACT_UPDATE_OFFLINE: '1' }, fetchImpl: async () => makeResponse(200, {}) }),
    /PEERPACT_UPDATE_OFFLINE/,
  );

  await assert.rejects(
    () => resolveRemotePluginSource({ env: {}, fetchImpl: async () => makeResponse(500, { message: 'boom' }) }),
    /HTTP 500/,
  );

  const validTar = buildTestTarGz([
    { name: 'plugin/plugin.json', data: JSON.stringify(MANIFEST) },
  ]);
  await assert.rejects(
    () => resolveRemotePluginSource({
      env: {},
      fetchImpl: async (url) => {
        if (url.endsWith('/releases/latest')) {
          return makeResponse(200, {
            tag_name: 'v0.1.0',
            assets: [
              { name: 'peerpact-plugin.tar.gz', browser_download_url: 'https://downloads.example.test/p.tgz' },
              { name: 'SHA256SUMS', browser_download_url: 'https://downloads.example.test/sums' },
            ],
          });
        }
        if (url.endsWith('/sums')) return makeResponse(200, `${'a'.repeat(64)}  peerpact-plugin.tar.gz\n`);
        return makeResponse(200, validTar);
      },
    }),
    /checksum mismatch/i,
  );

  const symlinkTar = buildTestTarGz([
    { name: 'PeerPact-main/plugin/plugin.json', data: JSON.stringify(MANIFEST) },
    { name: 'PeerPact-main/plugin/bad-link', type: '2', linkname: '/etc/passwd' },
  ]);
  await assert.rejects(
    () => resolveRemotePluginSource({
      env: {},
      fetchImpl: async (url) => (url.includes('codeload') ? makeResponse(200, symlinkTar) : makeResponse(404, {})),
    }),
    /unsafe archive link/i,
  );

  const traversalTar = buildTestTarGz([
    { name: 'PeerPact-main/plugin/../escape.txt', data: 'bad' },
  ]);
  await assert.rejects(
    () => resolveRemotePluginSource({
      env: {},
      fetchImpl: async (url) => (url.includes('codeload') ? makeResponse(200, traversalTar) : makeResponse(404, {})),
    }),
    /unsafe archive path/i,
  );
});
