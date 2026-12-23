import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const installer = fileURLToPath(new URL('./install-antigravity.mjs', import.meta.url));
const manifest = { name: 'PeerPact', author: 'fixture', homepage: 'https://example.test', repository: 'https://example.test' };

function snapshot(root) {
  const result = {};
  function visit(dir) {
    for (const name of fs.readdirSync(dir).sort()) {
      const file = path.join(dir, name);
      const stat = fs.lstatSync(file);
      result[path.relative(root, file)] = [stat.mtimeMs, stat.isSymbolicLink() ? fs.readlinkSync(file) : stat.isDirectory() ? 'directory' : fs.readFileSync(file, 'hex')];
      if (stat.isDirectory() && !stat.isSymbolicLink()) visit(file);
    }
  }
  visit(root);
  return result;
}

function fixture(run) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-installer-')));
  const source = path.join(root, 'source', 'plugin');
  const home = path.join(root, 'home');
  const target = path.join(home, 'plugins', 'peerpact');
  try {
    fs.mkdirSync(path.join(source, 'scripts', 'lib'), { recursive: true });
    fs.mkdirSync(path.join(source, 'skills', 'peerpact'), { recursive: true });
    fs.mkdirSync(home);
    assert.ok(fs.existsSync(installer), 'installer implementation is missing');
    fs.copyFileSync(installer, path.join(source, 'scripts', 'install-antigravity.mjs'));
    for (const name of fs.readdirSync(fileURLToPath(new URL('./lib/', import.meta.url)))) {
      if (name.endsWith('.mjs')) fs.copyFileSync(fileURLToPath(new URL(`./lib/${name}`, import.meta.url)), path.join(source, 'scripts', 'lib', name));
    }
    fs.writeFileSync(path.join(source, 'plugin.json'), JSON.stringify(manifest));
    fs.writeFileSync(path.join(source, 'hooks.json'), '{"hooks":{}}\n');
    fs.writeFileSync(path.join(source, 'mcp_config.json'), '{"mcpServers":{}}\n');
    fs.writeFileSync(path.join(source, 'skills', 'peerpact', 'SKILL.md'), '# PeerPact\n');
    const cli = (args = [], original = false) => {
      const res = spawnSync(process.execPath, [original ? installer : path.join(source, 'scripts', 'install-antigravity.mjs'), ...args], {
        env: { ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: path.join(home, '.config') },
        cwd: home,
        encoding: 'utf8',
        timeout: 60_000,
        maxBuffer: 4 * 1024 * 1024,
      });
      assert.ifError(res.error);
      assert.equal(res.signal, null, res.stderr);
      return { ...res, json: () => JSON.parse(res.stdout) };
    };
    run({ root, source, home, target, cli });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function succeeds(res) {
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
  return res.json();
}

function refuses(res, pattern) {
  assert.notEqual(res.status, 0, res.stdout);
  assert.match(`${res.stdout}\n${res.stderr}`, pattern);
}

test('default and explicit dry-run emit a structured plan without creating parents or markers', () => fixture(({ root, source, target, cli }) => {
  const before = snapshot(root);
  for (const flags of [[], ['--dry-run']]) {
    const plan = succeeds(cli([...flags, '--target', target]));
    assert.equal(plan.action, 'dry-run');
    assert.equal(plan.mode, 'symlink');
    assert.equal(plan.source, fs.realpathSync(source));
    assert.equal(plan.target, target);
    assert.ok(plan.files.includes('plugin.json'));
    assert.deepEqual(snapshot(root), before);
  }
}));

test('default target uses the isolated operating-system home', () => fixture(({ root, home, cli }) => {
  const before = snapshot(root);
  assert.equal(succeeds(cli()).target, path.join(home, '.gemini', 'config', 'plugins', 'peerpact'));
  assert.deepEqual(snapshot(root), before);
}));

test('missing target check fails without filesystem mutations', () => fixture(({ root, target, cli }) => {
  const before = snapshot(root);
  refuses(cli(['--check', '--target', target]), /missing/i);
  assert.deepEqual(snapshot(root), before);
}));

for (const mode of ['symlink', 'copy']) {
  test(`${mode} apply, auto-detected check and repeat apply are complete and idempotent`, () => fixture(({ root, source, target, cli }) => {
    const args = ['--apply', '--mode', mode, '--target', target];
    succeeds(cli(args));
    assert.equal(fs.lstatSync(target).isSymbolicLink(), mode === 'symlink');
    if (mode === 'symlink') assert.equal(fs.realpathSync(target), fs.realpathSync(source));
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(target, 'plugin.json'), 'utf8')), manifest);
    assert.equal(fs.readFileSync(path.join(target, 'skills', 'peerpact', 'SKILL.md'), 'utf8'), '# PeerPact\n');
    assert.equal(fs.existsSync(path.join(target, 'plugin')), false);
    const before = snapshot(root);
    assert.equal(succeeds(cli(['--check', '--target', target])).mode, mode);
    assert.deepEqual(snapshot(root), before, 'check must be read-only');
    succeeds(cli(args));
    assert.deepEqual(snapshot(root), before, 'idempotent apply must not rewrite files');
    refuses(cli(['--check', '--mode', mode === 'copy' ? 'symlink' : 'copy', '--target', target]), /mode|symlink|copy/i);
    assert.deepEqual(snapshot(root), before);
  }));
}

test('combined apply/check verifies the resulting installation', () => fixture(({ target, cli }) => {
  const result = succeeds(cli(['--apply', '--check', '--mode', 'copy', '--target', target]));
  assert.equal(result.action, 'apply');
  assert.equal(result.ok, true);
}));

test('copy updates unmodified managed assets but preserves unrelated user files', () => fixture(({ source, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.writeFileSync(path.join(target, 'user-note.txt'), 'keep me');
  fs.writeFileSync(path.join(source, 'hooks.json'), '{"hooks":{"updated":true}}\n');
  refuses(cli(['--check', '--target', target]), /drift|mismatch/i);
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  assert.equal(fs.readFileSync(path.join(target, 'hooks.json'), 'utf8'), '{"hooks":{"updated":true}}\n');
  assert.equal(fs.readFileSync(path.join(target, 'user-note.txt'), 'utf8'), 'keep me');
  succeeds(cli(['--check', '--target', target]));
}));

test('copy detects modified and missing assets; refuses to overwrite local edits', () => fixture(({ root, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.writeFileSync(path.join(target, 'hooks.json'), 'local edits');
  fs.unlinkSync(path.join(target, 'mcp_config.json'));
  const before = snapshot(root);
  refuses(cli(['--check', '--target', target]), /drift|missing/i);
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /drift|modified|conflict/i);
  assert.deepEqual(snapshot(root), before);
}));

test('copy reapply restores a missing managed file without nesting', () => fixture(({ target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.unlinkSync(path.join(target, 'hooks.json'));
  refuses(cli(['--check', '--target', target]), /missing/i);
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  succeeds(cli(['--check', '--target', target]));
  assert.equal(fs.existsSync(path.join(target, 'plugin')), false);
}));

test('invalid flags and modes fail before creating any path', () => fixture(({ root, target, cli }) => {
  const before = snapshot(root);
  for (const flags of [['--mode', 'bogus'], ['--mode'], ['--target'], ['--target', ''], ['--unknown'], ['--apply', '--dry-run']]) {
    refuses(cli(['--target', target, ...flags]), /mode|target|unknown|argument|dry-run/i);
    assert.deepEqual(snapshot(root), before);
  }
}));

test('root, system, home, source descendants and source ancestors are rejected', () => fixture(({ root, source, home, cli }) => {
  const before = snapshot(root);
  const system = process.platform === 'win32' ? path.join(path.parse(root).root, 'Windows', 'peerpact-test') : '/etc/peerpact-test';
  const systemTargets = [system, ...(process.platform === 'darwin' ? ['/private/etc/peerpact-test'] : [])];
  for (const target of [path.parse(root).root, ...systemTargets, home, source, path.join(source, 'nested'), path.dirname(source)]) {
    refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /unsafe|source|root|target/i);
    assert.deepEqual(snapshot(root), before);
  }
}));

test('Windows case aliases cannot replace protected plugin containers', () => fixture(({ root, home, cli }) => {
  if (process.platform !== 'win32') {
    // Non-Windows hosts cannot create case-insensitive/trailing-dot aliases, so
    // verify the production guard is actually present instead of skipping it.
    const implementation = fs.readFileSync(installer, 'utf8');
    assert.match(implementation, /process\.platform === 'win32'/);
    assert.match(implementation, /\.toLowerCase\(\)/);
    assert.match(implementation, /\[\. \]\$\/\.test\(path\.basename\(target\)\)/);
    assert.match(implementation, /\[:\*\?"<>\|\]/);
    return;
  }
  const container = path.join(home, '.gemini', 'config', 'plugins');
  fs.mkdirSync(container, { recursive: true });
  const before = snapshot(root);
  for (const name of ['PLUGINS', 'plugins.', 'plugins ']) {
    refuses(cli(['--apply', '--target', path.join(home, '.gemini', 'config', name)]), /unsafe|target/i);
    assert.deepEqual(snapshot(root), before);
  }
}));

test('unowned nonempty directories and regular files are never overwritten', () => fixture(({ root, target, cli }) => {
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'plugin.json'), JSON.stringify(manifest));
  fs.writeFileSync(path.join(target, 'user-note.txt'), 'preserve');
  const before = snapshot(root);
  for (const mode of ['copy', 'symlink']) {
    refuses(cli(['--apply', '--mode', mode, '--target', target]), /unowned|conflict|non-empty/i);
    assert.deepEqual(snapshot(root), before);
  }
  const file = path.join(root, 'regular-file');
  fs.writeFileSync(file, 'preserve');
  refuses(cli(['--apply', '--target', file]), /conflict|directory|file/i);
  assert.equal(fs.readFileSync(file, 'utf8'), 'preserve');
}));

test('empty directories can be installed without plugin/plugin nesting', () => fixture(({ target, cli }) => {
  fs.mkdirSync(target, { recursive: true });
  succeeds(cli(['--apply', '--target', target]));
  succeeds(cli(['--check', '--target', target]));
  assert.equal(fs.existsSync(path.join(target, 'plugin')), false);
}));

test('wrong and dangling target links fail check and apply without replacing the link', () => fixture(({ root, target, cli }) => {
  const other = path.join(root, 'other');
  fs.mkdirSync(other);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.symlinkSync(other, target, process.platform === 'win32' ? 'junction' : 'dir');
  for (const dangling of [false, true]) {
    if (dangling) fs.rmdirSync(other);
    const before = snapshot(root);
    refuses(cli(['--check', '--target', target]), /link|drift|missing/i);
    refuses(cli(['--apply', '--target', target]), /link|conflict|drift/i);
    assert.deepEqual(snapshot(root), before);
  }
}));

test('target parent aliases cannot bypass source-overlap protection', () => fixture(({ root, source, cli }) => {
  const alias = path.join(root, 'source-alias');
  fs.symlinkSync(source, alias, process.platform === 'win32' ? 'junction' : 'dir');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--target', path.join(alias, 'nested')]), /source|unsafe/i);
  assert.deepEqual(snapshot(root), before);
}));

test('copy refuses linked asset directories instead of writing outside the target', () => fixture(({ root, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.rmSync(path.join(target, 'skills'), { recursive: true });
  const external = path.join(root, 'external');
  fs.mkdirSync(external);
  fs.symlinkSync(external, path.join(target, 'skills'), process.platform === 'win32' ? 'junction' : 'dir');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /link|conflict|directory/i);
  refuses(cli(['--check', '--target', target]), /link|drift|missing/i);
  assert.deepEqual(snapshot(root), before);
}));

test('copy refuses a new source asset colliding with an unowned user file', () => fixture(({ root, source, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.writeFileSync(path.join(target, 'new.txt'), 'user content');
  fs.writeFileSync(path.join(source, 'new.txt'), 'new source content');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /unowned|conflict/i);
  assert.deepEqual(snapshot(root), before);
}));

test('copy rejects malformed and traversal ownership metadata without writes', () => fixture(({ root, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  for (const marker of ['{', JSON.stringify({ version: 1, name: 'peerpact', mode: 'copy', files: { '../outside.txt': '0'.repeat(64) } })]) {
    fs.writeFileSync(path.join(target, '.peerpact-install.json'), marker);
    const before = snapshot(root);
    refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /ownership|marker|invalid/i);
    assert.deepEqual(snapshot(root), before);
  }
}));

test('copy refuses hardlinked managed assets instead of modifying an external file', () => fixture(({ root, source, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  const external = path.join(root, 'external-hooks.json');
  fs.linkSync(path.join(target, 'hooks.json'), external);
  fs.writeFileSync(path.join(source, 'hooks.json'), '{"hooks":{"updated":true}}\n');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /link|conflict/i);
  assert.deepEqual(snapshot(root), before);
}));

test('copy refuses hardlinked ownership markers before refreshing ownership', () => fixture(({ root, source, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.linkSync(path.join(target, '.peerpact-install.json'), path.join(root, 'external-marker.json'));
  fs.writeFileSync(path.join(source, 'new.txt'), 'new asset');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /link|ownership|marker/i);
  assert.deepEqual(snapshot(root), before);
}));

test('installer refuses mode conversion rather than deleting a managed directory or link', () => fixture(({ root, target, cli }) => {
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.writeFileSync(path.join(target, 'user-note.txt'), 'keep');
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'symlink', '--target', target]), /mode|copy|conflict/i);
  assert.deepEqual(snapshot(root), before);
}));

test('real repository source installs complete plugin assets in an isolated target', () => fixture(({ target, cli }) => {
  succeeds(cli(['--apply', '--check', '--mode', 'copy', '--target', target], true));
  for (const file of ['plugin.json', 'hooks.json', 'mcp_config.json', 'scripts/wait-event.mjs', 'skills/peerpact/SKILL.md', 'rules/AGENTS.md', 'sidecars/peer_ui/index.html', 'adapters/registry.json']) {
    assert.ok(fs.existsSync(path.join(target, file)), `missing ${file}`);
  }
}));

test('installer --update-mode incremental preserves user files and updates modified assets', () => fixture(({ source, target, cli }) => {
  fs.copyFileSync(fileURLToPath(new URL('./updater.mjs', import.meta.url)), path.join(source, 'scripts', 'updater.mjs'));
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  fs.writeFileSync(path.join(target, 'user-custom.txt'), 'keep me');
  fs.writeFileSync(path.join(source, 'hooks.json'), '{"hooks":{"v":2}}\n');

  const dry = succeeds(cli(['--dry-run', '--mode', 'copy', '--update-mode', 'incremental', '--target', target]));
  assert.equal(dry.action, 'dry-run');
  assert.equal(dry.updateMode, 'incremental');
  assert.ok(dry.filesUpdated.includes('hooks.json'));
  assert.equal(fs.readFileSync(path.join(target, 'hooks.json'), 'utf8'), '{"hooks":{}}\n');

  const res = succeeds(cli(['--apply', '--mode', 'copy', '--update-mode', 'incremental', '--target', target]));
  assert.equal(res.action, 'apply');
  assert.equal(res.updateMode, 'incremental');
  assert.equal(fs.readFileSync(path.join(target, 'hooks.json'), 'utf8'), '{"hooks":{"v":2}}\n');
  assert.equal(fs.readFileSync(path.join(target, 'user-custom.txt'), 'utf8'), 'keep me');
  succeeds(cli(['--check', '--target', target]));
}));

test('installer --update-mode clean removes stale managed files and passes --check', () => fixture(({ source, target, cli }) => {
  fs.copyFileSync(fileURLToPath(new URL('./updater.mjs', import.meta.url)), path.join(source, 'scripts', 'updater.mjs'));
  fs.writeFileSync(path.join(source, 'scripts', 'stale.mjs'), '// old\n');
  succeeds(cli(['--apply', '--mode', 'copy', '--target', target]));
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'stale.mjs')), true);

  fs.unlinkSync(path.join(source, 'scripts', 'stale.mjs'));
  const res = succeeds(cli(['--apply', '--mode', 'copy', '--update-mode', 'clean', '--target', target]));
  assert.equal(res.action, 'apply');
  assert.equal(res.updateMode, 'clean');
  assert.ok(res.filesRemoved.includes('scripts/stale.mjs'));
  assert.equal(fs.existsSync(path.join(target, 'scripts', 'stale.mjs')), false);
  succeeds(cli(['--check', '--target', target]));
}));

test('installer rejects invalid --update-mode and symlink combination without mutating target', () => fixture(({ root, source, target, cli }) => {
  fs.copyFileSync(fileURLToPath(new URL('./updater.mjs', import.meta.url)), path.join(source, 'scripts', 'updater.mjs'));
  const before = snapshot(root);
  refuses(cli(['--apply', '--mode', 'copy', '--update-mode', 'bogus', '--target', target]), /update mode|incremental|clean/i);
  refuses(cli(['--apply', '--mode', 'symlink', '--update-mode', 'clean', '--target', target]), /--mode copy/i);
  assert.deepEqual(snapshot(root), before);
}));

test('installer --update-mode upgrades manual cp -r peerpact copy without marker while refusing unowned non-peerpact dirs', () => fixture(({ root, home, source, target, cli }) => {
  fs.copyFileSync(fileURLToPath(new URL('./updater.mjs', import.meta.url)), path.join(source, 'scripts', 'updater.mjs'));
  fs.mkdirSync(path.join(target, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(target, 'plugin.json'), JSON.stringify(manifest));
  fs.writeFileSync(path.join(target, 'hooks.json'), '{"hooks":{"legacy":true}}\n');
  fs.writeFileSync(path.join(target, 'scripts', 'stale-legacy.mjs'), '// stale\n');
  fs.writeFileSync(path.join(target, 'user-custom.txt'), 'keep legacy custom note\n');

  // Non-update-mode --apply still refuses an unowned directory lacking .peerpact-install.json.
  refuses(cli(['--apply', '--mode', 'copy', '--target', target]), /unowned|ownership marker/i);

  // --dry-run --update-mode incremental succeeds without mutating.
  const dry = succeeds(cli(['--dry-run', '--update-mode', 'incremental', '--target', target]));
  assert.equal(dry.action, 'dry-run');
  assert.equal(dry.updateMode, 'incremental');
  assert.equal(fs.existsSync(path.join(target, '.peerpact-install.json')), false);

  // --apply --update-mode incremental upgrades files, writes .peerpact-install.json, and preserves custom files.
  const inc = succeeds(cli(['--apply', '--update-mode', 'incremental', '--target', target]));
  assert.equal(inc.action, 'apply');
  assert.equal(inc.updateMode, 'incremental');
  assert.equal(fs.readFileSync(path.join(target, 'hooks.json'), 'utf8'), '{"hooks":{}}\n');
  assert.equal(fs.readFileSync(path.join(target, 'user-custom.txt'), 'utf8'), 'keep legacy custom note\n');
  assert.equal(fs.existsSync(path.join(target, '.peerpact-install.json')), true);
  succeeds(cli(['--check', '--target', target]));

  // Clean update mode also works on a fresh manual cp -r peerpact copy and removes stale managed files.
  const cleanTarget = path.join(home, 'plugins-clean', 'peerpact');
  fs.mkdirSync(path.join(cleanTarget, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(cleanTarget, 'plugin.json'), JSON.stringify(manifest));
  fs.writeFileSync(path.join(cleanTarget, 'scripts', 'stale-legacy.mjs'), '// stale\n');
  fs.writeFileSync(path.join(cleanTarget, 'user-custom.txt'), 'keep clean custom\n');
  const cleanRes = succeeds(cli(['--apply', '--update-mode', 'clean', '--target', cleanTarget]));
  assert.equal(cleanRes.action, 'apply');
  assert.equal(cleanRes.updateMode, 'clean');
  assert.ok(cleanRes.filesRemoved.includes('scripts/stale-legacy.mjs'));
  assert.equal(fs.existsSync(path.join(cleanTarget, 'scripts', 'stale-legacy.mjs')), false);
  assert.equal(fs.readFileSync(path.join(cleanTarget, 'user-custom.txt'), 'utf8'), 'keep clean custom\n');
  succeeds(cli(['--check', '--target', cleanTarget]));

  // Unowned non-peerpact dir or peerpact dir with mismatched plugin.json name is still refused.
  const otherDir = path.join(home, 'plugins', 'not-peerpact');
  fs.mkdirSync(otherDir, { recursive: true });
  fs.writeFileSync(path.join(otherDir, 'plugin.json'), JSON.stringify(manifest));
  const wrongManifestDir = path.join(home, 'plugins-wrong', 'peerpact');
  fs.mkdirSync(wrongManifestDir, { recursive: true });
  fs.writeFileSync(path.join(wrongManifestDir, 'plugin.json'), JSON.stringify({ ...manifest, name: 'OtherPlugin' }));
  const otherBefore = snapshot(root);
  refuses(cli(['--apply', '--update-mode', 'incremental', '--target', otherDir]), /unowned|ownership marker/i);
  refuses(cli(['--apply', '--update-mode', 'incremental', '--target', wrongManifestDir]), /unowned|ownership marker/i);
  assert.equal(fs.existsSync(path.join(wrongManifestDir, '.peerpact-install.json')), false);
  assert.deepEqual(snapshot(root), otherBefore);
}));
