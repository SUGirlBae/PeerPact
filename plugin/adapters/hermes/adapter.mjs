#!/usr/bin/env node
// Hermes Agent headless adapter (`hermes -z <framed_prompt>`).

import { pathToFileURL } from 'node:url';
import { buildAgentCommand, dispatchAgent, renderHostConfig } from '../../scripts/agent-dispatch.mjs';

export const HERMES_CAPABILITIES = Object.freeze({
  id: 'hermes',
  agentKey: 'hermes',
  consumer: 'hermes',
  hook_events: Object.freeze(['pre_llm_call']),
  supports_roles: true,
  supports_checkpoints: true,
});

export function buildHermesCommand(request, options = {}) {
  return buildAgentCommand('hermes', request, options);
}

export function renderHermesConfig(options = {}) {
  return renderHostConfig('hermes', options);
}

export async function runHermes(request, options = {}) {
  return dispatchAgent('hermes', request, options);
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const args = process.argv.slice(2);
  if (args.includes('--render-config')) {
    const transport = args.includes('--http') ? 'http' : 'stdio';
    const platform = args.includes('--wsl') || args.includes('--linux') ? 'linux' : process.platform;
    process.stdout.write(renderHermesConfig({ transport, platform }).text);
  } else {
    process.stdout.write('usage: node plugin/adapters/hermes/adapter.mjs [--render-config [--http] [--wsl]]\n');
  }
}
