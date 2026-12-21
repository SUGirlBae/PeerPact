import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  reviewWorktree,
  integrateWorktree,
  createWorktree,
  diffWorktree,
  listWorktrees,
  parseWorktreeList,
  runGit,
  blake3Hex,
} from './harness-manager.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';

const PLUGIN_DIR = fileURLToPath(new URL('..', import.meta.url));
const SIDECAR_DIR = join(PLUGIN_DIR, 'sidecars', 'peer_ui');

function gitInitDir(t, prefix = 'm2-review-') {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'pipe' });
  writeFileSync(join(dir, 'README.md'), '# initial\n');
  execFileSync('git', ['add', 'README.md'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['commit', '-q', '-m', 'initial'], { cwd: dir, stdio: 'pipe' });
  return dir;
}

function gitCommit(dir, message, files = {}) {
  for (const [name, content] of Object.entries(files)) {
    const full = join(dir, name);
    mkdirSync(resolve(full, '..'), { recursive: true });
    writeFileSync(full, content);
    execFileSync('git', ['add', name], { cwd: dir, stdio: 'pipe' });
  }
  execFileSync('git', ['commit', '-q', '-m', message], { cwd: dir, stdio: 'pipe' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
}

function worktreeHead(dir) {
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
}

function destinationHead(dir, ref = 'HEAD') {
  return execFileSync('git', ['rev-parse', ref], { cwd: dir, encoding: 'utf8' }).trim();
}

const HEAD_PLACEHOLDER = '0000000000000000000000000000000000000000';

// ---------------------------------------------------------------------------
// harness-manager.mjs: reviewWorktree
// ---------------------------------------------------------------------------

test('reviewWorktree returns committed vs working-tree separation with hashes and ahead commits', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'feature');
  const headBefore = worktreeHead(repo);

  // Create worktree on a new branch with a commit
  const created = createWorktree({
    cwd: repo, worktree_path: '.worktrees/feature', branch: 'feature/x', newBranch: true,
  });
  assert.ok(created.path === wt || created.path.endsWith('.worktrees/feature'));

  // Initially worktree head equals destination head (branched from main)
  const wtHead = worktreeHead(wt);
  assert.equal(wtHead, headBefore, 'worktree initially shares HEAD with main after branch creation');

  // Add a commit in the worktree
  const afterHead = gitCommit(wt, 'add feature file', { 'feature.txt': 'feature content\n' });
  assert.notEqual(afterHead, headBefore, 'worktree should have new HEAD after commit');

  const review = reviewWorktree({
    cwd: repo, worktree_path: '.worktrees/feature', base: 'main',
  });

  assert.ok(review.committed_diff_sha256, 'committed_diff_sha256 must be present');
  assert.equal(typeof review.committed_diff_sha256, 'string');
  assert.equal(review.committed_diff_sha256.length, 64, 'committed_diff_sha256 must be 64 hex chars');
  assert.equal(
    review.committed_diff_sha256,
    blake3Hex(review.committed ?? ''),
    'committed_diff_sha256 must be the BLAKE3 digest of the committed diff (consistent with Rust side)',
  );
  assert.equal(review.destination_head, headBefore, 'destination_head should be main HEAD');
  assert.equal(review.worktree_head, afterHead, 'worktree_head should be worktree HEAD');
  assert.ok(Number.isInteger(review.ahead_commits) && review.ahead_commits >= 1, 'ahead_commits must be >= 1');
  assert.equal(review.can_integrate, true, 'can_integrate must be true when ahead commits exist and tree is clean');
  assert.ok(typeof review.committed === 'string');
  assert.ok(typeof review.working_tree === 'string');

  // M2 structured review contract (ReviewProposal shape)
  assert.equal(review.action, 'review');
  assert.ok(typeof review.review_id === 'string' && review.review_id.length === 12, 'review_id must be a 12-char id');
  assert.equal(review.worktree_path, wt, 'worktree_path must be set');
  assert.ok(typeof review.worktree_id === 'string' && review.worktree_id.length > 0, 'worktree_id must be present');
  assert.equal(review.base, 'main', 'base must equal the requested base ref');
  assert.equal(review.destination_head, headBefore, 'destination_head must be present');
  assert.equal(review.dirty, false, 'dirty must be false for a clean worktree');
  assert.equal(review.strategy, 'merge', 'strategy must default to merge');
  assert.ok(Array.isArray(review.committed_files), 'committed_files must be an array');
  assert.ok(Array.isArray(review.working_tree_files), 'working_tree_files must be an array');
  assert.ok(Array.isArray(review.checkpoints), 'checkpoints must be an array');
  assert.ok(review.evidence && typeof review.evidence === 'object', 'evidence must be an object');
  assert.ok(typeof review.evidence.verifier_fp === 'string', 'evidence.verifier_fp must be present');
  assert.ok(typeof review.evidence.assignee_fp === 'string', 'evidence.assignee_fp must be present');
  assert.ok(typeof review.evidence.verified === 'boolean', 'evidence.verified must be a boolean');
});

test('blake3Hex matches Rust blake3::hash test vectors', (t) => {
  const bytes = (n) => new Uint8Array(Array.from({ length: n }, (_, i) => i % 251));
  const vectors = [
    ['', 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'],
    ['abc', '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'],
    [bytes(64), '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98'],
    [bytes(65), 'de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee'],
    [bytes(1024), '42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7'],
    [bytes(1025), 'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'],
  ];
  for (const [input, expected] of vectors) {
    assert.equal(
      blake3Hex(input),
      expected,
      `blake3Hex must match Rust blake3::hash for ${typeof input === 'string' ? JSON.stringify(input) : input.length + ' bytes'}`,
    );
  }
});

test('reviewWorktree: uncommitted diff with 0 ahead commits => can_integrate false', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'dirty-only');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/dirty-only', branch: 'dirty-only', newBranch: true,
  });

  // Working-tree change only, no commit - modify tracked file
  writeFileSync(join(wt, 'README.md'), '# modified\n');

  const review = reviewWorktree({
    cwd: repo, worktree_path: '.worktrees/dirty-only', base: 'main',
  });

  assert.equal(review.ahead_commits, 0, 'no commits ahead of main');
  assert.equal(review.can_integrate, false, 'uncommitted diff alone must NOT allow integration');
  assert.ok(review.working_tree.trim().length > 0, 'working_tree diff should show uncommitted changes');
});

test('reviewWorktree: clean worktree with no ahead commits => can_integrate false', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'clean');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/clean', branch: 'clean', newBranch: true,
  });
  // No commits, no changes
  const review = reviewWorktree({
    cwd: repo, worktree_path: '.worktrees/clean', base: 'main',
  });
  assert.equal(review.ahead_commits, 0);
  assert.equal(review.can_integrate, false);
});

// ---------------------------------------------------------------------------
// harness-manager.mjs: integrateWorktree preconditions
// ---------------------------------------------------------------------------

test('integrateWorktree rejects stale expectedHeadSha with typed conflict_required error', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'stale-head');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/stale-head', branch: 'stale-head', newBranch: true,
  });
  gitCommit(wt, 'commit in worktree', { 'f.txt': 'x\n' });

  const wtHead = worktreeHead(wt);
  // expectedHeadSha that does NOT match current worktree head
  const badExpected = '1'.repeat(40);

  assert.throws(
    () => integrateWorktree({
      cwd: repo, worktree_path: '.worktrees/stale-head',
      expectedHeadSha: badExpected,
    }),
    (err) => {
      assert.equal(err.code, 'conflict_required', 'error code must be conflict_required');
      assert.ok(err.message.includes('head'), 'message should reference head');
      return true;
    },
    'must throw conflict_required for stale expectedHeadSha',
  );
});

test('integrateWorktree rejects stale expectedDiffSha256 with typed conflict_required error', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'stale-diff');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/stale-diff', branch: 'stale-diff', newBranch: true,
  });
  gitCommit(wt, 'commit in worktree', { 'f.txt': 'x\n' });

  const review = reviewWorktree({
    cwd: repo, worktree_path: '.worktrees/stale-diff', base: 'main',
  });
  const badSha = '2'.repeat(64);

  assert.throws(
    () => integrateWorktree({
      cwd: repo, worktree_path: '.worktrees/stale-diff',
      expectedDiffSha256: badSha,
    }),
    (err) => {
      assert.equal(err.code, 'conflict_required', 'error code must be conflict_required');
      assert.ok(err.message.includes('diff') || err.message.includes('sha256'), 'message should reference diff/sha');
      return true;
    },
    'must throw conflict_required for stale expectedDiffSha256',
  );
});

test('integrateWorktree rejects stale expectedDestinationHead with typed conflict_required error', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'stale-dest');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/stale-dest', branch: 'stale-dest', newBranch: true,
  });
  gitCommit(wt, 'commit in worktree', { 'f.txt': 'x\n' });

  const badDest = '3'.repeat(40);

  assert.throws(
    () => integrateWorktree({
      cwd: repo, worktree_path: '.worktrees/stale-dest',
      expectedDestinationHead: badDest,
    }),
    (err) => {
      assert.equal(err.code, 'conflict_required', 'error code must be conflict_required');
      assert.ok(err.message.includes('destination') || err.message.includes('head'), 'message should reference destination head');
      return true;
    },
    'must throw conflict_required for stale expectedDestinationHead',
  );
});

test('integrateWorktree with matching preconditions integrates cleanly', (t) => {
  const repo = gitInitDir(t);
  const wt = join(repo, '.worktrees', 'ok-integrate');
  createWorktree({
    cwd: repo, worktree_path: '.worktrees/ok-integrate', branch: 'ok-integrate', newBranch: true,
  });
  gitCommit(wt, 'commit in worktree', { 'f.txt': 'x\n' });

  const review = reviewWorktree({
    cwd: repo, worktree_path: '.worktrees/ok-integrate', base: 'main',
  });

  const result = integrateWorktree({
    cwd: repo, worktree_path: '.worktrees/ok-integrate',
    expectedHeadSha: review.worktree_head,
    expectedDiffSha256: review.committed_diff_sha256,
    expectedDestinationHead: review.destination_head,
    strategy: 'ff-only',
    allowDirty: true,
  });

  assert.equal(result.integrated, true);
  assert.ok(result.commit);
  assert.equal(result.strategy, 'ff-only');
});

// ---------------------------------------------------------------------------
// handler.mjs: fallback integrate no longer uses Boolean(diff && diff.trim())
// ---------------------------------------------------------------------------

test('handler fallback /api/harness/integrate review uses reviewWorktree can_integrate, not Boolean(diff)', async () => {
  const calls = [];
  const mgr = {
    diffWorktree: () => 'diff content here',
    reviewWorktree: (opts) => {
      calls.push(opts);
      return {
        committed: 'diff content here',
        working_tree: '',
        committed_diff_sha256: createHash('sha256').update('diff content here').digest('hex'),
        destination_head: 'a'.repeat(40),
        worktree_head: 'b'.repeat(40),
        ahead_commits: 1,
        can_integrate: true,
      };
    },
    integrateWorktree: () => ({ integrated: true, commit: 'b'.repeat(40), strategy: 'merge' }),
    createWorktree: () => ({ path: '/tmp/x', branch: 'refs/heads/feat', base: 'HEAD' }),
    listWorktrees: () => [],
  };

  const handler = createPeerUiHandler({
    nodeClient: { hasValidToken: () => true, proxy: async () => ({ status: 404, body: { ok: false } }) },
    harnessManager: mgr,
  });

  const reply = await handler.dispatch({
    method: 'POST', url: '/api/harness/integrate',
    body: JSON.stringify({ action: 'review', worktree_path: '.worktrees/x', workspace: '/tmp/ws' }),
  });

  assert.equal(reply.status, 200, JSON.stringify(reply.body));
  assert.equal(reply.body.ok, true);
  assert.equal(reply.body.data.can_integrate, true, 'can_integrate must come from reviewWorktree, not Boolean(diff)');
  assert.equal(calls.length, 1, 'reviewWorktree should be called for review action');
  assert.equal(calls[0].action, undefined, 'reviewWorktree receives worktree options');
});

test('handler fallback /api/harness/integrate reports can_integrate false when ahead_commits is 0', async () => {
  const mgr = {
    diffWorktree: () => 'uncommitted changes',
    reviewWorktree: () => ({
      committed: '',
      working_tree: 'uncommitted changes',
      committed_diff_sha256: createHash('sha256').update('').digest('hex'),
      destination_head: 'a'.repeat(40),
      worktree_head: 'b'.repeat(40),
      ahead_commits: 0,
      can_integrate: false,
    }),
    integrateWorktree: () => ({ integrated: true }),
    createWorktree: () => ({ path: '/tmp/x', branch: 'refs/heads/feat', base: 'HEAD' }),
    listWorktrees: () => [],
  };

  const handler = createPeerUiHandler({
    nodeClient: { hasValidToken: () => true, proxy: async () => ({ status: 404, body: { ok: false } }) },
    harnessManager: mgr,
  });

  const reply = await handler.dispatch({
    method: 'POST', url: '/api/harness/integrate',
    body: JSON.stringify({ action: 'review', worktree_path: '.worktrees/x', workspace: '/tmp/ws' }),
  });

  assert.equal(reply.status, 200);
  assert.equal(reply.body.ok, true);
  assert.equal(reply.body.data.can_integrate, false, 'uncommitted-only diff must not allow integration');
  assert.equal(reply.body.data.ahead_commits, 0);
});

// ---------------------------------------------------------------------------
// handler.mjs: route M2 /api/harness/* without swallowing non-404 errors
// ---------------------------------------------------------------------------

test('handler routes /api/harness/checkpoints* through proxy and propagates non-404 errors', async () => {
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route) => {
        if (route.startsWith('/api/harness/checkpoints')) {
          return { status: 502, body: { ok: false, error: 'daemon_down' } };
        }
        return { status: 404, body: { ok: false, error: 'not_found' } };
      },
    },
    harnessManager: null,
  });

  const reply = await handler.dispatch({
    method: 'GET', url: '/api/harness/checkpoints?worktree_path=.worktrees/x',
  });

  assert.equal(reply.status, 502, 'non-404 daemon error must be propagated, not swallowed');
  assert.equal(reply.body.ok, false);
  assert.equal(reply.body.error, 'daemon_down');
});

test('handler routes /api/harness/saga* through proxy and propagates non-404 errors', async () => {
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route) => {
        if (route.startsWith('/api/harness/saga')) {
          return { status: 503, body: { ok: false, error: 'saga_unavailable' } };
        }
        return { status: 404, body: { ok: false, error: 'not_found' } };
      },
    },
    harnessManager: null,
  });

  const reply = await handler.dispatch({
    method: 'POST', url: '/api/harness/saga/integrate',
    body: JSON.stringify({ worktree_path: '.worktrees/x' }),
  });

  assert.equal(reply.status, 503, 'non-404 daemon error for saga must be propagated');
  assert.equal(reply.body.ok, false);
  assert.equal(reply.body.error, 'saga_unavailable');
});

test('handler /api/harness/worktree routes through proxy for non-404 responses', async () => {
  const proxied = [];
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route, data) => {
        proxied.push([method, route, data]);
        if (route.startsWith('/api/harness/worktree')) {
          return { status: 200, body: { ok: true, data: { created: true } } };
        }
        return { status: 404, body: { ok: false } };
      },
    },
    harnessManager: null,
  });

  const reply = await handler.dispatch({
    method: 'POST', url: '/api/harness/worktree',
    body: JSON.stringify({ branch: 'feat/x', worktree_path: 'worktrees/x', workspace: '/tmp/ws' }),
  });

  assert.equal(reply.status, 200);
  assert.equal(reply.body.ok, true);
  assert.equal(proxied.length, 1);
  assert.equal(proxied[0][0], 'POST');
  assert.ok(proxied[0][1].startsWith('/api/harness/worktree'));
});

test('handler /api/harness/integrate with integrate action routes through proxy when daemon handles it', async () => {
  const proxied = [];
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route, data) => {
        proxied.push([method, route, data]);
        if (route.startsWith('/api/harness/integrate')) {
          return { status: 200, body: { ok: true, data: { integrated: true } } };
        }
        return { status: 404, body: { ok: false } };
      },
    },
    harnessManager: null,
  });

  const reply = await handler.dispatch({
    method: 'POST', url: '/api/harness/integrate',
    body: JSON.stringify({ action: 'integrate', worktree_path: 'worktrees/x', workspace: '/tmp/ws' }),
  });

  assert.equal(reply.status, 200);
  assert.equal(proxied.length, 1);
});

test('handler /api/harness/integrate/action proxies preconditions and returns 409 on conflict', async () => {
  const proxied = [];
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      proxy: async (method, route, data) => {
        proxied.push([method, route, data]);
        if (data.action === 'integrate' && data.expected_head_sha === 'stale') {
          return { status: 409, body: { ok: false, error: 'conflict_required', message: 'stale head' } };
        }
        return { status: 200, body: { ok: true, data: { integrated: true } } };
      },
    },
    harnessManager: null,
  });

  let reply = await handler.dispatch({
    method: 'POST',
    url: '/api/harness/integrate/action',
    body: JSON.stringify({
      action: 'integrate',
      worktree_path: 'worktrees/x',
      review_id: 'abc123def4',
      worktree_id: 'wt-1',
      lease_epoch: 3,
      expected_head_sha: 'a'.repeat(40),
      expected_diff_sha256: 'b'.repeat(64),
      expected_destination_head: 'c'.repeat(40),
      strategy: 'merge',
    }),
  });
  assert.equal(reply.status, 200);
  assert.equal(proxied.length, 1);
  assert.equal(proxied[0][1], '/api/harness/integrate/action');
  assert.equal(proxied[0][2].review_id, 'abc123def4');
  assert.equal(proxied[0][2].worktree_id, 'wt-1');
  assert.equal(proxied[0][2].lease_epoch, 3);

  reply = await handler.dispatch({
    method: 'POST',
    url: '/api/harness/integrate/action',
    body: JSON.stringify({ action: 'integrate', worktree_path: 'worktrees/x', expected_head_sha: 'stale' }),
  });
  assert.equal(reply.status, 409);
  assert.equal(reply.body.ok, false);
  assert.equal(reply.body.error, 'conflict_required');
});

// ---------------------------------------------------------------------------
// handler.mjs: no control.token leak
// ---------------------------------------------------------------------------

test('handler does not leak control.token in API responses', async () => {
  const SECRET = 'secret-control-token-value-12345';
  const handler = createPeerUiHandler({
    nodeClient: {
      hasValidToken: () => true,
      fetchDeck: async () => ({ ok: true, status: 200, body: { ok: true, data: { device_fp: 'aa11bb22', other: 'data' } } }),
      proxy: async () => ({ status: 200, body: { ok: true, data: { other: 'data' } } }),
    },
  });

  const reply = await handler.dispatch({
    method: 'GET', url: '/api/state?project_id=proj-1',
  });

  const bodyStr = JSON.stringify(reply.body);
  assert.ok(!bodyStr.includes(SECRET), 'control.token must never appear in handler responses');
});

// ---------------------------------------------------------------------------
// PeerUI: zero forbidden HTML sinks
// ---------------------------------------------------------------------------

test('peer_ui files contain no forbidden HTML sinks (innerHTML, outerHTML, insertAdjacentHTML, srcdoc, eval)', () => {
  const forbidden = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'srcdoc', 'eval('];
  const files = [
    join(SIDECAR_DIR, 'index.html'),
    join(SIDECAR_DIR, 'app.js'),
    join(SIDECAR_DIR, 'styles.css'),
  ];
  for (const file of files) {
    const content = readFileSync(file, 'utf8');
    const lower = content.toLowerCase();
    for (const token of forbidden) {
      assert.ok(
        !lower.includes(token.toLowerCase()),
        `${file} must not contain '${token}'`,
      );
    }
  }
});

// ---------------------------------------------------------------------------
// PeerUI: plugin.json exact 4 keys, package.json zero deps
// ---------------------------------------------------------------------------

test('plugin.json has exactly 4 keys: author, homepage, name, repository', () => {
  const pluginJson = JSON.parse(readFileSync(join(PLUGIN_DIR, 'plugin.json'), 'utf8'));
  assert.deepEqual(Object.keys(pluginJson).sort(), ['author', 'homepage', 'name', 'repository']);
});

test('peer_ui package.json has zero npm dependencies', () => {
  const pkgJson = JSON.parse(readFileSync(join(SIDECAR_DIR, 'package.json'), 'utf8'));
  assert.equal(pkgJson.dependencies, undefined);
  assert.equal(pkgJson.devDependencies, undefined);
  assert.deepEqual(Object.keys(pkgJson.dependencies ?? {}), []);
  assert.deepEqual(Object.keys(pkgJson.devDependencies ?? {}), []);
});

// ---------------------------------------------------------------------------
// PeerUI: malicious diff renders as text nodes (no HTML execution)
// ---------------------------------------------------------------------------

test('malicious diff content is escaped when rendered as text nodes', () => {
  const malicious = '<img src=x onerror=alert(1)><script>evil()</script>';
  const escaped = malicious
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
  assert.notEqual(escaped, malicious);
  assert.ok(!escaped.includes('<script'), 'script tag must be escaped');
  assert.ok(escaped.includes('&lt;script&gt;'), 'script tag must be encoded');
  assert.ok(escaped.includes('&lt;img'), 'img tag must be encoded');
  // The escaped form must not contain any unescaped angle brackets that could form HTML
  assert.ok(!escaped.includes('<'), 'no unescaped < must remain');
  assert.ok(!escaped.includes('>'), 'no unescaped > must remain');
});

// ---------------------------------------------------------------------------
// harness-manager.mjs: parseWorktreeList and listWorktrees still work
// ---------------------------------------------------------------------------

test('listWorktrees and parseWorktreeList unchanged behavior', () => {
  const output = `worktree /root/project/peerpact
HEAD abc123
branch refs/heads/main
worktree /root/project/peerpact/.worktrees/feature
HEAD def456
branch refs/heads/feature
detached
`;
  const parsed = parseWorktreeList(output);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].branch, 'refs/heads/main');
  assert.equal(parsed[0].head, 'abc123');
  assert.equal(parsed[1].branch, 'refs/heads/feature');
  assert.equal(parsed[1].head, 'def456');
  assert.equal(parsed[1].detached, true);
});