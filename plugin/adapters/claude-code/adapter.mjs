#!/usr/bin/env node
// Claude Code headless adapter (`claude -p <framed_prompt> [--mcp-config <path>]`).

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../../scripts/lib/is-main.mjs';
import { buildAgentCommand, dispatchAgent, renderHostConfig } from '../../scripts/agent-dispatch.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CLAUDE_MCP_CONFIG = path.join(HERE, '.mcp.json');
export const CLAUDE_CAPABILITIES = Object.freeze({
  id: 'claude',
  agentKey: 'claude-code',
  consumer: 'claude',
  hook_events: Object.freeze(['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop']),
  supports_roles: true,
  supports_checkpoints: true,
});

export function buildClaudeCommand(request, options = {}) {
  return buildAgentCommand('claude', request, options);
}

export function renderClaudeConfig(options = {}) {
  return renderHostConfig('claude-code', options);
}

export async function runClaude(request, options = {}) {
  return dispatchAgent('claude', request, options);
}

const invokedDirectly = isMainModule(import.meta.url);
if (invokedDirectly) {
  const args = process.argv.slice(2);
  if (args.includes('--render-config')) {
    const transport = args.includes('--http') ? 'http' : 'stdio';
    const platform = args.includes('--wsl') || args.includes('--linux') ? 'linux' : process.platform;
    process.stdout.write(renderClaudeConfig({ transport, platform }).text);
  } else {
    process.stdout.write('usage: node plugin/adapters/claude-code/adapter.mjs [--render-config [--http] [--wsl]]\n');
  }
}
