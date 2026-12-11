#!/usr/bin/env node
// Non-destructive Qoder MCP & hooks installer.
// Live `qodercli` reads `user` scope `mcpServers` from `<configDir>/settings.json`
// and `project` scope `mcpServers` from `<projectDir>/.mcp.json`.
// Defaults to dry-run preview unless `--apply` is explicitly passed.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { REPO_ROOT, selectMcpCommand } from '../../scripts/agent-dispatch.mjs';

export function buildInstallPlan(options = {}) {
  const scope = options.scope === 'project' ? 'project' : 'user';
  const projectDir = options.projectDir || options.cwd || process.cwd();
  const configDir = options.configDir
    || (scope === 'project' ? path.join(projectDir, '.qoder') : path.join(os.homedir(), '.qoder'));
  const repoRoot = options.repoRoot || REPO_ROOT;
  const platform = options.platform || process.platform;
  const mcpUrl = options.mcpUrl || 'http://127.0.0.1:8787/mcp';
  const transport = options.transport === 'http' ? 'http' : 'stdio';

  const stdio = selectMcpCommand({ platform, repoRoot, mcpUrl });
  const mcpEntry = transport === 'http'
    ? { type: 'http', url: mcpUrl }
    : { command: stdio.command, args: stdio.args, env: { PEERPACT_MCP_URL: mcpUrl } };

  const waitScript = path.join(repoRoot, 'plugin', 'scripts', 'wait-event.mjs');
  const hooksPatch = {
    SessionStart: [{ hooks: [{ type: 'command', command: `node ${JSON.stringify(waitScript)} --arm`, timeout: 10 }] }],
    UserPromptSubmit: [{ hooks: [{ type: 'command', command: `node ${JSON.stringify(waitScript)} --drain`, timeout: 10 }] }],
    PreToolUse: [{ hooks: [{ type: 'command', command: `node ${JSON.stringify(waitScript)} --drain`, timeout: 10 }] }],
    Stop: [{ hooks: [{ type: 'command', command: `node ${JSON.stringify(waitScript)} --drain`, timeout: 10 }] }],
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

export function applyInstallPlan(plan, options = {}) {
  if (options.apply !== true) {
    return { applied: false, dryRun: true, plan };
  }
  mkdirSync(plan.configDir, { recursive: true });
  mkdirSync(path.dirname(plan.mcpPath), { recursive: true });

  const mcpDoc = readJsonOrEmpty(plan.mcpPath);
  const mcpServers = mcpDoc.mcpServers && typeof mcpDoc.mcpServers === 'object' ? { ...mcpDoc.mcpServers } : {};
  mcpServers.peerpact = plan.mcpEntry;
  writeFileSync(plan.mcpPath, `${JSON.stringify({ ...mcpDoc, mcpServers }, null, 2)}\n`, 'utf8');

  const settingsDoc = readJsonOrEmpty(plan.settingsPath);
  const existingHooks = settingsDoc.hooks && typeof settingsDoc.hooks === 'object' ? { ...settingsDoc.hooks } : {};
  for (const [eventName, entries] of Object.entries(plan.hooksPatch)) {
    const current = Array.isArray(existingHooks[eventName]) ? existingHooks[eventName] : [];
    const filtered = current.filter((item) => !JSON.stringify(item).includes('wait-event.mjs'));
    existingHooks[eventName] = [...filtered, ...entries];
  }
  writeFileSync(plan.settingsPath, `${JSON.stringify({ ...settingsDoc, hooks: existingHooks }, null, 2)}\n`, 'utf8');

  return { applied: true, dryRun: false, mcpPath: plan.mcpPath, settingsPath: plan.settingsPath };
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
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
