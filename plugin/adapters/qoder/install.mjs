#!/usr/bin/env node
// Non-destructive Qoder MCP & hooks installer.
// Live `qodercli` reads `user` scope `mcpServers` from `<configDir>/settings.json`
// and `project` scope `mcpServers` from `<projectDir>/.mcp.json`.
// Defaults to dry-run preview unless `--apply` is explicitly passed.

import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isMainModule } from '../../scripts/lib/is-main.mjs';
import { copyFileAtomic, writeFileAtomic } from '../../scripts/lib/atomic-write.mjs';
import { assertSafeConfigPath, resolvePluginScript, resolveRoleGroupEnv, selectMcpCommand } from '../../scripts/agent-dispatch.mjs';

export function buildInstallPlan(options = {}) {
  const scope = options.scope === 'project' ? 'project' : 'user';
  const projectDir = options.projectDir || options.cwd || process.cwd();
  const configDir = options.configDir
    || (scope === 'project' ? path.join(projectDir, '.qoder') : path.join(os.homedir(), '.qoder'));
  const platform = options.platform || process.platform;
  const mcpUrl = options.mcpUrl || 'http://127.0.0.1:8787/mcp';
  const transport = options.transport === 'http' ? 'http' : 'stdio';
  const roleGroupEnv = resolveRoleGroupEnv({ ...options, env: options.env ?? {} });

  const stdio = selectMcpCommand({
    platform,
    repoRoot: options.repoRoot,
    pluginRoot: options.pluginRoot,
    mcpUrl,
  });
  const mcpEntry = transport === 'http'
    ? { type: 'http', url: mcpUrl, ...(Object.keys(roleGroupEnv).length > 0 ? { env: roleGroupEnv } : {}) }
    : { command: stdio.command, args: stdio.args, env: { PEERPACT_MCP_URL: mcpUrl, ...roleGroupEnv } };

  const waitScript = resolvePluginScript('wait-event.mjs', {
    platform,
    repoRoot: options.repoRoot,
    pluginRoot: options.pluginRoot,
  }).replace(/\\/g, '/');
  const hooksPatch = {
    SessionStart: [{ hooks: [{ type: 'command', command: `node "${waitScript}" --arm --format qoder --event SessionStart --consumer qoder`, timeout: 10 }] }],
    UserPromptSubmit: [{ hooks: [{ type: 'command', command: `node "${waitScript}" --drain --format qoder --event UserPromptSubmit --consumer qoder`, timeout: 10 }] }],
    PreToolUse: [{ hooks: [{ type: 'command', command: `node "${waitScript}" --drain --format qoder --event PreToolUse --consumer qoder`, timeout: 10 }] }],
    Stop: [{ hooks: [{ type: 'command', command: `node "${waitScript}" --drain --format qoder --event Stop --consumer qoder`, timeout: 10 }] }],
  };

  const settingsPath = path.join(configDir, 'settings.json');
  const mcpPath = scope === 'project'
    ? (options.mcpPath || path.join(projectDir, '.mcp.json'))
    : settingsPath;

  return {
    scope,
    projectDir,
    configDir,
    mcpPath,
    settingsPath,
    mcpEntry,
    hooksPatch,
    qodercliCommand: transport === 'http'
      ? ['qodercli', 'mcp', 'add', '--transport', 'http', '--scope', scope, 'peerpact', mcpUrl]
      : ['qodercli', 'mcp', 'add', '--scope', scope, 'peerpact', '--', stdio.command, ...stdio.args],
  };
}

function readJsonOrEmpty(filePath) {
  if (!existsSync(filePath)) return {};
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

function backupOnce(filePath) {
  if (!existsSync(filePath)) return null;
  const bakPath = `${filePath}.peerpact.bak`;
  if (!existsSync(bakPath)) {
    copyFileAtomic(filePath, bakPath);
  }
  return bakPath;
}

export function applyInstallPlan(plan, options = {}) {
  if (options.apply !== true) {
    return { applied: false, dryRun: true, plan };
  }
  for (const filePath of [plan.mcpPath, plan.settingsPath]) {
    assertSafeConfigPath(filePath);
    assertSafeConfigPath(`${filePath}.peerpact.bak`);
    assertSafeConfigPath(`${filePath}.peerpact.installed.json`);
  }
  mkdirSync(plan.configDir, { recursive: true });
  mkdirSync(path.dirname(plan.mcpPath), { recursive: true });

  const mcpBackup = backupOnce(plan.mcpPath);
  const mcpDoc = readJsonOrEmpty(plan.mcpPath);
  const mcpServers = mcpDoc.mcpServers && typeof mcpDoc.mcpServers === 'object' ? { ...mcpDoc.mcpServers } : {};
  mcpServers['peerpact'] = plan.mcpEntry;
  writeFileAtomic(plan.mcpPath, `${JSON.stringify({ ...mcpDoc, mcpServers }, null, 2)}\n`, 'utf8');

  const settingsBackup = plan.settingsPath === plan.mcpPath ? mcpBackup : backupOnce(plan.settingsPath);
  const settingsDoc = readJsonOrEmpty(plan.settingsPath);
  const existingHooks = settingsDoc.hooks && typeof settingsDoc.hooks === 'object' ? { ...settingsDoc.hooks } : {};
  const previous = readJsonOrEmpty(`${plan.settingsPath}.peerpact.installed.json`);
  for (const [eventName, entries] of Object.entries(plan.hooksPatch)) {
    const current = Array.isArray(existingHooks[eventName]) ? existingHooks[eventName] : [];
    const owned = new Set([...(previous.hooksPatch?.[eventName] ?? []), ...entries].map((item) => JSON.stringify(item)));
    const filtered = current.filter((item) => !owned.has(JSON.stringify(item)));
    existingHooks[eventName] = [...filtered, ...entries];
  }
  writeFileAtomic(plan.settingsPath, `${JSON.stringify({ ...settingsDoc, hooks: existingHooks }, null, 2)}\n`, 'utf8');
  writeFileAtomic(`${plan.settingsPath}.peerpact.installed.json`, `${JSON.stringify({ mcpEntry: plan.scope === 'user' ? plan.mcpEntry : undefined, hooksPatch: plan.hooksPatch })}\n`, 'utf8');

  return {
    applied: true,
    dryRun: false,
    mcpPath: plan.mcpPath,
    settingsPath: plan.settingsPath,
    backupPath: settingsBackup ?? mcpBackup,
  };
}

const invokedDirectly = isMainModule(import.meta.url);
if (invokedDirectly) {
  const args = process.argv.slice(2);
  const cfgIdx = args.indexOf('--config-dir');
  const configDir = cfgIdx !== -1 ? args[cfgIdx + 1] : undefined;
  const projIdx = args.indexOf('--project-dir');
  const projectDir = projIdx !== -1 ? args[projIdx + 1] : undefined;
  const scope = args.includes('--project') ? 'project' : 'user';
  const transport = args.includes('--http') ? 'http' : 'stdio';
  const apply = args.includes('--apply');
  const plan = buildInstallPlan({ scope, configDir, projectDir, transport });
  const outcome = applyInstallPlan(plan, { apply });
  process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
}
