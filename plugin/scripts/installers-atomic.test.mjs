import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { installAdapterConfig, uninstallAdapterConfig, renderHostConfig } from './agent-dispatch.mjs';
import { applyInstallPlan, buildInstallPlan } from '../adapters/qoder/install.mjs';

function sandbox(fn) {
  const homeDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'peerpact-installer-atomic-'));
  try { return fn(homeDir); } finally { fs.rmSync(homeDir, { recursive: true, force: true }); }
}
function seed(filePath, text) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, text);
}
function targetDir(homeDir) { return path.join(homeDir, '.gemini', 'config', 'plugins', 'peerpact'); }
function sourcePlugin(homeDir) {
  const pluginRoot = path.join(homeDir, 'source-plugin');
  seed(path.join(pluginRoot, 'hooks.json'), '{"peerpact-events":{"enabled":true}}\n');
  seed(path.join(pluginRoot, 'mcp_config.json'), '{"sourceTemplate":true}\n');
  seed(path.join(pluginRoot, 'asset.txt'), 'new complete asset\n');
  seed(path.join(pluginRoot, 'scripts', 'nested-asset.mjs'), '// nested complete asset\n');
  return pluginRoot;
}
function tempFiles(root) {
  return fs.readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const entryPath = path.join(root, entry.name);
    return entry.isDirectory() ? tempFiles(entryPath) : entry.name.includes('.tmp.') ? [entryPath] : [];
  });
}
function failRenameTo(filePath, fn) {
  const original = fs.renameSync;
  let intercepted = false;
  fs.renameSync = (from, to) => {
    if (path.resolve(to) === path.resolve(filePath)) {
      intercepted = true;
      const error = new Error('injected rename failure'); error.code = 'EIO'; throw error;
    }
    return original(from, to);
  };
  syncBuiltinESMExports();
  try { fn(); assert.equal(intercepted, true, `destination must use atomic rename: ${filePath}`); }
  finally { fs.renameSync = original; syncBuiltinESMExports(); }
}

test('agy_refuses_customized_unowned_mcp_before_any_mutation', () => sandbox((homeDir) => {
  const pluginRoot = sourcePlugin(homeDir);
  const target = targetDir(homeDir);
  const mcpPath = path.join(target, 'mcp_config.json');
  seed(mcpPath, '{"userOwned":true}\n');
  const result = installAdapterConfig('agy', { homeDir, pluginRoot });
  assert.equal(result.ok, false);
  assert.match(result.message, /unowned|modified/i);
  assert.equal(fs.readFileSync(mcpPath, 'utf8'), '{"userOwned":true}\n');
  assert.deepEqual(fs.readdirSync(target), ['mcp_config.json']);
}));

test('agy_owned_reinstall_skips_markers_and_restores_both_original_configs', () => sandbox((homeDir) => {
  const pluginRoot = sourcePlugin(homeDir);
  const target = targetDir(homeDir);
  const hooksPath = path.join(target, 'hooks.json');
  const mcpPath = path.join(target, 'mcp_config.json');
  const hooksOriginal = fs.readFileSync(path.join(pluginRoot, 'hooks.json'), 'utf8');
  const mcpOriginal = renderHostConfig('agy', { homeDir, pluginRoot }).text;
  seed(hooksPath, hooksOriginal); seed(mcpPath, mcpOriginal);
  // Source ownership and backup artifacts are never distributable assets.
  seed(path.join(pluginRoot, '.peerpact.installed'), 'source marker must not overwrite target marker');
  seed(path.join(pluginRoot, 'hooks.json.peerpact.installed'), 'source hook marker');
  seed(path.join(pluginRoot, 'mcp_config.json.peerpact.installed'), 'source MCP marker');
  seed(path.join(pluginRoot, 'mcp_config.json.peerpact.bak'), 'source backup');
  assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot }).ok, true);
  assert.equal(fs.existsSync(path.join(target, '.peerpact.installed')), true);
  assert.notEqual(fs.readFileSync(path.join(target, '.peerpact.installed'), 'utf8'), 'source marker must not overwrite target marker');
  assert.equal(fs.readFileSync(`${mcpPath}.peerpact.bak`, 'utf8'), mcpOriginal);
  assert.equal(fs.readFileSync(`${hooksPath}.peerpact.bak`, 'utf8'), hooksOriginal);
  seed(path.join(pluginRoot, 'asset.txt'), 'updated complete asset\n');
  const second = installAdapterConfig('agy', { homeDir, pluginRoot, role: 'reviewer' });
  assert.equal(second.ok, true, second.message);
  assert.match(fs.readFileSync(mcpPath, 'utf8'), /reviewer/);
  assert.equal(fs.readFileSync(path.join(target, 'asset.txt'), 'utf8'), 'updated complete asset\n');
  assert.equal(fs.readFileSync(`${mcpPath}.peerpact.bak`, 'utf8'), mcpOriginal, 'backup is one-time');
  const out = uninstallAdapterConfig('agy', { homeDir });
  assert.equal(out.ok, true, out.message); assert.equal(out.restoredFromBackup, true);
  assert.equal(fs.readFileSync(mcpPath, 'utf8'), mcpOriginal);
  assert.equal(fs.readFileSync(hooksPath, 'utf8'), hooksOriginal);
  assert.equal(fs.existsSync(`${mcpPath}.peerpact.installed`), false);
  assert.equal(fs.existsSync(`${mcpPath}.peerpact.bak`), false);
}));

test('agy_reinstall_refuses_owned_but_edited_mcp_and_uninstall_preserves_user_edits', () => sandbox((homeDir) => {
  const pluginRoot = sourcePlugin(homeDir);
  assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot }).ok, true);
  const target = targetDir(homeDir);
  const mcpPath = path.join(target, 'mcp_config.json');
  const hooksPath = path.join(target, 'hooks.json');
  seed(mcpPath, '{"customizedAfterInstall":true}\n');
  seed(hooksPath, '{"peerpact-events":{"enabled":true},"userHook":true}\n');
  const mcpEdited = fs.readFileSync(mcpPath, 'utf8');
  const hooksEdited = fs.readFileSync(hooksPath, 'utf8');
  assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot, role: 'reviewer' }).ok, false);
  assert.equal(fs.readFileSync(hooksPath, 'utf8'), hooksEdited);
  assert.equal(uninstallAdapterConfig('agy', { homeDir }).ok, true);
  assert.equal(fs.readFileSync(mcpPath, 'utf8'), mcpEdited);
  assert.equal(fs.readFileSync(hooksPath, 'utf8'), hooksEdited);
}));

test('agy_uninstall_removes_new_untouched_owned_mcp_but_never_unowned_mcp', () => sandbox((homeDir) => {
  const pluginRoot = sourcePlugin(homeDir);
  assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot }).ok, true);
  const mcpPath = path.join(targetDir(homeDir), 'mcp_config.json');
  assert.equal(uninstallAdapterConfig('agy', { homeDir }).ok, true);
  assert.equal(fs.existsSync(mcpPath), false);
  seed(mcpPath, '{"unowned":true}\n');
  assert.equal(uninstallAdapterConfig('agy', { homeDir }).ok, true);
  assert.equal(fs.readFileSync(mcpPath, 'utf8'), '{"unowned":true}\n');
}));

for (const suffix of ['', '.peerpact.bak', '.peerpact.installed']) {
  test(`agy_rejects_hardlinked_mcp_path_${suffix || 'config'}_before_mutation`, () => sandbox((homeDir) => {
    const pluginRoot = sourcePlugin(homeDir);
    const target = targetDir(homeDir);
    const victim = path.join(homeDir, 'victim.json');
    seed(victim, 'protected\n'); fs.mkdirSync(target, { recursive: true });
    fs.linkSync(victim, path.join(target, `mcp_config.json${suffix}`));
    assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot }).ok, false);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'protected\n');
    assert.equal(fs.existsSync(path.join(target, 'hooks.json')), false);
  }));
}

test('agy_uninstall_restores_untouched_mcp_even_when_hooks_are_user_edited', () => sandbox((homeDir) => {
  const pluginRoot = sourcePlugin(homeDir);
  const target = targetDir(homeDir);
  const mcpPath = path.join(target, 'mcp_config.json');
  const hooksPath = path.join(target, 'hooks.json');
  const original = renderHostConfig('agy', { homeDir, pluginRoot }).text;
  seed(mcpPath, original);
  const out = installAdapterConfig('agy', { homeDir, pluginRoot });
  assert.equal(out.ok, true, out.message);
  const editedHooks = '{"peerpact-events":{"enabled":true},"userAdded":true}\n';
  seed(hooksPath, editedHooks);
  assert.equal(uninstallAdapterConfig('agy', { homeDir }).restoredFromBackup, true);
  assert.equal(fs.readFileSync(mcpPath, 'utf8'), original);
  assert.equal(fs.readFileSync(hooksPath, 'utf8'), editedHooks);
  assert.equal(fs.existsSync(`${mcpPath}.peerpact.installed`), false);
}));

for (const rel of ['hooks.json', 'mcp_config.json']) {
  test(`agy_rejects_source_config_symlink_${rel}_before_any_mutation`, () => sandbox((homeDir) => {
    const pluginRoot = sourcePlugin(homeDir);
    const sourcePath = path.join(pluginRoot, rel);
    const victim = path.join(homeDir, 'outside-source.json');
    seed(victim, fs.readFileSync(sourcePath));
    fs.rmSync(sourcePath); fs.symlinkSync(victim, sourcePath, 'file');
    const result = installAdapterConfig('agy', { homeDir, pluginRoot });
    assert.equal(result.ok, false, result.message);
    assert.equal(fs.existsSync(targetDir(homeDir)), false);
  }));
}

for (const rel of ['mcp_config.json.peerpact.bak', 'mcp_config.json.peerpact.installed', '.peerpact.installed']) {
  test(`agy_rejects_nonfile_control_path_${rel}_before_any_mutation`, () => sandbox((homeDir) => {
    const pluginRoot = sourcePlugin(homeDir);
    const target = targetDir(homeDir);
    fs.mkdirSync(path.join(target, rel), { recursive: true });
    const result = installAdapterConfig('agy', { homeDir, pluginRoot });
    assert.equal(result.ok, false, result.message);
    assert.deepEqual(fs.readdirSync(target), [rel]);
  }));
}

const atomicCases = [
  ['qoder_backup', 'qoder', '.qoder/settings.json', '.peerpact.bak', '{"theme":"dark"}\n'],
  ['qoder_settings', 'qoder', '.qoder/settings.json', '', '{"theme":"dark"}\n'],
  ['qoder_marker', 'qoder', '.qoder/settings.json', '.peerpact.installed.json', '{"theme":"dark"}\n'],
  ['codex_config', 'codex', '.codex/config.toml', '', 'model = "user"\n'],
  ['codex_marker', 'codex', '.codex/config.toml', '.peerpact.installed', 'model = "user"\n'],
  ['hermes_config', 'hermes', '.hermes/config.yaml', '', 'model: user\n'],
  ['hermes_marker', 'hermes', '.hermes/config.yaml', '.peerpact.installed', 'model: user\n'],
];
for (const [label, agent, rel, suffix, original] of atomicCases) {
  test(`installer_atomic_rename_failure_${label}_cleans_temp_without_partial_destination`, () => sandbox((homeDir) => {
    const configPath = path.join(homeDir, rel); seed(configPath, original);
    const failedPath = `${configPath}${suffix}`;
    failRenameTo(failedPath, () => {
      const result = installAdapterConfig(agent, { homeDir });
      assert.equal(result.ok, false, result.message);
    });
    assert.deepEqual(tempFiles(homeDir), []);
    if (!suffix) assert.equal(fs.readFileSync(configPath, 'utf8'), original);
    else assert.equal(fs.existsSync(failedPath), false);
  }));
}
for (const suffix of ['.peerpact.bak', '', '.peerpact.installed.json']) {
  test(`qoder_apply_atomic_rename_failure_${suffix || 'settings'}_cleans_temp`, () => sandbox((homeDir) => {
    const configDir = path.join(homeDir, '.qoder');
    const plan = buildInstallPlan({ configDir, platform: 'linux', env: {} });
    const original = '{"theme":"dark"}\n'; seed(plan.settingsPath, original);
    const failedPath = `${plan.settingsPath}${suffix}`;
    failRenameTo(failedPath, () => assert.throws(() => applyInstallPlan(plan, { apply: true }), /injected rename failure/));
    assert.deepEqual(tempFiles(homeDir), []);
    if (!suffix) assert.equal(fs.readFileSync(plan.settingsPath, 'utf8'), original);
    else assert.equal(fs.existsSync(failedPath), false);
  }));
}
for (const rel of ['asset.txt', 'hooks.json', 'hooks.json.peerpact.installed', 'mcp_config.json', 'mcp_config.json.peerpact.installed', '.peerpact.installed']) {
  test(`agy_atomic_rename_failure_${rel}_cleans_temp_without_partial_destination`, () => sandbox((homeDir) => {
    const pluginRoot = sourcePlugin(homeDir);
    const failedPath = path.join(targetDir(homeDir), rel);
    failRenameTo(failedPath, () => assert.equal(installAdapterConfig('agy', { homeDir, pluginRoot }).ok, false));
    assert.deepEqual(tempFiles(homeDir), []);
    assert.equal(fs.existsSync(failedPath), false);
  }));
}

test('installer_atomic_write_failure_cleans_exclusive_temp_and_preserves_original', () => sandbox((homeDir) => {
  const configPath = path.join(homeDir, '.qoder', 'settings.json');
  const original = '{"theme":"keep"}\n'; seed(configPath, original);
  const originalWrite = fs.writeSync;
  const originalWriteFile = fs.writeFileSync;
  let intercepted = false;
  const failWrite = () => { intercepted = true; throw new Error('injected write failure'); };
  fs.writeSync = failWrite;
  fs.writeFileSync = (filePath, data, options) => {
    if (String(filePath).includes('.tmp.') && options?.flag === 'wx') {
      // Simulate a mid-write error: the exclusive temp exists and contains only
      // a prefix, which must be removed without changing the destination.
      originalWriteFile(filePath, 'partial', options);
      return failWrite();
    }
    return originalWriteFile(filePath, data, options);
  };
  syncBuiltinESMExports();
  try { assert.equal(installAdapterConfig('qoder', { homeDir }).ok, false); }
  finally { fs.writeSync = originalWrite; fs.writeFileSync = originalWriteFile; syncBuiltinESMExports(); }
  assert.equal(intercepted, true);
  assert.equal(fs.readFileSync(configPath, 'utf8'), original);
  assert.equal(fs.existsSync(`${configPath}.peerpact.bak`), false);
  assert.deepEqual(tempFiles(homeDir), []);
}));
