#!/usr/bin/env node
// Qoder CLI headless adapter for PeerPact (`qodercli`).
// Enforces exact flag order:
//   qodercli --mcp-config <path> --no-session-persistence -o json -p -- <framed_prompt>

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../../scripts/lib/is-main.mjs';
import { buildAgentCommand, dispatchAgent, renderHostConfig } from '../../scripts/agent-dispatch.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_QODER_MCP_CONFIG = path.join(HERE, 'mcp.json');
export const QODER_CAPABILITIES = Object.freeze({
  id: 'qodercli',
  agentKey: 'qoder',
  consumer: 'qoder',
  hook_events: Object.freeze(['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop']),
  supports_roles: true,
  supports_checkpoints: true,
});

export function buildQoderCommand(request, options = {}) {
  return buildAgentCommand('qodercli', request, {
    ...options,
    mcpConfig: options.mcpConfig || DEFAULT_QODER_MCP_CONFIG,
  });
}

export function renderQoderConfig(options = {}) {
  return renderHostConfig('qoder', options);
}

export async function runQoder(request, options = {}) {
  return dispatchAgent(
    { kind: 'qodercli', mcpConfig: options.mcpConfig || DEFAULT_QODER_MCP_CONFIG },
    request,
    options,
  );
}

const invokedDirectly = isMainModule(import.meta.url);
if (invokedDirectly) {
  const args = process.argv.slice(2);
  if (args.includes('--render-config')) {
    const transport = args.includes('--http') ? 'http' : 'stdio';
    const platform = args.includes('--wsl') || args.includes('--linux') ? 'linux' : process.platform;
    process.stdout.write(renderQoderConfig({ transport, platform }).text);
  } else {
    process.stdout.write('usage: node plugin/adapters/qoder/adapter.mjs [--render-config [--http] [--wsl]]\n');
  }
}
