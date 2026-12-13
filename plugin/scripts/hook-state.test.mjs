import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { acquireConversationLock, LOCK_STALE_MS } from './lib/hook-state.mjs';

function stateDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'peerpact-state-lock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('conversation mutex never expires a live owner by age', (t) => {
  const dir = stateDir(t);
  const release = acquireConversationLock(dir, 'live-owner');
  assert.equal(typeof release, 'function');
  const file = path.join(dir, 'peerpact-hook-live-owner.lock');
  const old = new Date(Date.now() - LOCK_STALE_MS * 2);
  utimesSync(file, old, old);
  const second = acquireConversationLock(dir, 'live-owner');
  if (second) second();
  release();
  assert.equal(second, null);
});

test('conversation mutex release cannot erase a replacement ownership generation', (t) => {
  const dir = stateDir(t);
  const release = acquireConversationLock(dir, 'generation');
  const file = path.join(dir, 'peerpact-hook-generation.lock');
  const replacement = JSON.stringify({ pid: process.pid, token: 'different-owner' });
  writeFileSync(file, replacement);
  release();
  assert.equal(readFileSync(file, 'utf8'), replacement);
});

test('conversation mutex does not reclaim malformed abandoned ownership', (t) => {
  const dir = stateDir(t);
  const file = path.join(dir, 'peerpact-hook-unknown.lock');
  writeFileSync(file, 'partial owner');
  const old = new Date(Date.now() - LOCK_STALE_MS * 2);
  utimesSync(file, old, old);
  const release = acquireConversationLock(dir, 'unknown');
  if (release) release();
  assert.equal(release, null);
});
