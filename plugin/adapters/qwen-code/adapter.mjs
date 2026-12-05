#!/usr/bin/env node
// Qwen Code headless adapter (`qwen -p <framed_prompt>`).

import { pathToFileURL } from 'node:url';
import { buildAgentCommand, dispatchAgent, renderHostConfig } from '../../scripts/agent-dispatch.mjs';

export function buildQwenCommand(request, options = {}) {
  return buildAgentCommand('qwen', request, options);
}

export function renderQwenConfig(options = {}) {
  return renderHostConfig('qwen-code', options);
}

export async function runQwen(request, options = {}) {
  return dispatchAgent('qwen', request, options);
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const args = process.argv.slice(2);
  if (args.includes('--render-config')) {
    const transport = args.includes('--http') ? 'http' : 'stdio';
    const platform = args.includes('--wsl') || args.includes('--linux') ? 'linux' : process.platform;
    process.stdout.write(renderQwenConfig({ transport, platform }).text);
  } else {
    process.stdout.write('usage: node plugin/adapters/qwen-code/adapter.mjs [--render-config [--http] [--wsl]]\n');
  }
}
