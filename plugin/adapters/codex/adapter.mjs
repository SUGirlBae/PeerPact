#!/usr/bin/env node
// OpenAI Codex CLI adapter for PeerPact (`codex exec <framed_prompt>`).

import { pathToFileURL } from 'node:url';
import { buildAgentCommand, dispatchAgent, renderHostConfig } from '../../scripts/agent-dispatch.mjs';

// Codex CLI rejects `additionalContext` on PreToolUse; strictly omit PreToolUse.
export const CODEX_CAPABILITIES = Object.freeze({
  id: 'codex',
  agentKey: 'codex',
  consumer: 'codex',
  hook_events: Object.freeze(['SessionStart', 'UserPromptSubmit', 'Stop']),
  supports_roles: true,
  supports_checkpoints: true,
});

export function buildCodexCommand(request, options = {}) {
  return buildAgentCommand('codex', request, options);
}

export function renderCodexConfig(options = {}) {
  return renderHostConfig('codex', options);
}

export async function runCodex(request, options = {}) {
  return dispatchAgent('codex', request, options);
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const args = process.argv.slice(2);
  if (args.includes('--render-config')) {
    const transport = args.includes('--http') ? 'http' : 'stdio';
    const platform = args.includes('--wsl') || args.includes('--linux') ? 'linux' : process.platform;
    process.stdout.write(renderCodexConfig({ transport, platform }).text);
  } else {
    process.stdout.write('usage: node plugin/adapters/codex/adapter.mjs [--render-config [--http] [--wsl]]\n');
  }
}
