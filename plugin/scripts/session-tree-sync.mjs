#!/usr/bin/env node
// Clean-room local session index, lineage, search, and project-scoped payload helpers.
// Node.js standard library only; discovery is read-only and bounded.

import { constants } from 'node:fs';
import { lstat, open, readdir, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const SESSION_TREE_VERSION = 1;
export const DEFAULT_LIMITS = Object.freeze({
  maxDepth: 12,
  maxFiles: 5000,
  maxDirectories: 10000,
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 32 * 1024 * 1024,
  maxSessions: 2000,
  maxLineBytes: 512 * 1024,
  maxMessagesPerSession: 2000,
});

const home = os.homedir();
export const DEFAULT_SESSION_ROOTS = Object.freeze([
  { path: path.join(home, '.gemini', 'antigravity', 'brain'), kind: 'antigravity' },
  { path: path.join(home, '.gemini', 'antigravity', 'swarm'), kind: 'swarm' },
  { path: path.join(home, '.gemini', 'antigravity', 'teamwork'), kind: 'teamwork' },
  { path: path.join(home, '.claude', 'projects'), kind: 'claude' },
  { path: path.join(home, '.codex', 'sessions'), kind: 'codex' },
  { path: path.join(home, '.qwen', 'sessions'), kind: 'qwen' },
  { path: path.join(home, '.hermes', 'sessions'), kind: 'hermes' },
  { path: path.join(home, '.qoder', 'sessions'), kind: 'qoder' },
  { path: path.join(home, '.qoder', 'projects'), kind: 'qoder' },
]);

const SECRET_KEY = /(?:secret|token|password|passwd|api[_-]?key|private[_-]?key|credential|authorization|cookie|^env$)/i;
const REDACTED = '[REDACTED]';
const MAX_TEXT_LENGTH = 200_000;
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

function mergeLimits(input = {}) {
  const out = { ...DEFAULT_LIMITS };
  for (const [key, value] of Object.entries(input)) {
    if (!hasOwn(out, key)) continue;
    if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`limits.${key} must be a positive safe integer`);
    out[key] = Math.min(value, DEFAULT_LIMITS[key]);
  }
  return out;
}

function redactString(value) {
  let text = value.length > MAX_TEXT_LENGTH ? `${value.slice(0, MAX_TEXT_LENGTH)}…[TRUNCATED]` : value;
  text = text.replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, REDACTED);
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, `Bearer ${REDACTED}`);
  text = text.replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, REDACTED);
  text = text.replace(/\bAKIA[0-9A-Z]{16}\b/g, REDACTED);
  text = text.replace(/(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth(?:orization)?|password|passwd|secret|client[_-]?secret)\b\s*[=:]\s*)(["']?)([^\s"',;}&]+)(\2)/gi, (_m, prefix, quote, _secret, suffix) => `${prefix}${quote}${REDACTED}${suffix}`);
  text = text.replace(/(https?:\/\/)[^\s/@:]+:[^\s/@]+@/gi, '$1[REDACTED]@');
  return text;
}

/** Recursively redact secret-like keys and common credential values in JSON-compatible data. */
export function redactSecrets(value, options = {}) {
  const maxDepth = Number.isSafeInteger(options.maxDepth) && options.maxDepth > 0 ? Math.min(options.maxDepth, 100) : 100;
  const maxNodes = Number.isSafeInteger(options.maxNodes) && options.maxNodes > 0 ? Math.min(options.maxNodes, 100000) : 20000;
  const seen = new WeakMap();
  let nodes = 0;
  const walk = (item, depth) => {
    if (typeof item === 'string') return redactString(item);
    if (item === null || typeof item !== 'object') return item;
    if (depth >= maxDepth) return '[MAX_DEPTH]';
    if (seen.has(item)) return '[CIRCULAR]';
    if (nodes >= maxNodes) return '[MAX_NODES]';
    nodes += 1;
    const output = Array.isArray(item) ? [] : {};
    seen.set(item, output);
    if (Array.isArray(item)) {
      for (const child of item.slice(0, Math.max(0, maxNodes - nodes))) output.push(walk(child, depth + 1));
    } else {
      for (const [key, child] of Object.entries(item).slice(0, Math.max(0, maxNodes - nodes))) output[key] = SECRET_KEY.test(key) ? REDACTED : walk(child, depth + 1);
    }
    return output;
  };
  return walk(value, 0);
}

function normalizeRoots(roots) {
  const input = roots ?? DEFAULT_SESSION_ROOTS;
  if (!Array.isArray(input)) throw new TypeError('roots must be an array');
  return input.map((item) => {
    const entry = typeof item === 'string' ? { path: item } : item;
    if (!entry || typeof entry !== 'object' || typeof entry.path !== 'string' || !entry.path.trim()) {
      throw new TypeError('each root must be a path string or { path, kind, workspace }');
    }
    return {
      path: path.resolve(entry.path),
      kind: typeof entry.kind === 'string' && entry.kind ? entry.kind : inferKind(entry.path),
      workspace: typeof entry.workspace === 'string' ? entry.workspace : null,
    };
  });
}

function inferKind(value) {
  const name = String(value).toLowerCase();
  for (const kind of ['antigravity', 'claude', 'codex', 'qoder', 'qwen', 'hermes', 'teamwork', 'swarm']) {
    if (name.includes(kind)) return kind;
  }
  return 'local';
}

function inside(base, candidate) {
  const relative = path.relative(base, candidate);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function normalizeWorkspace(value) {
  if (typeof value !== 'string' || value.length > 4096) return null;
  let candidate = value.trim();
  if (!candidate) return null;
  if (candidate.startsWith('file://')) {
    try { candidate = fileURLToPath(candidate); } catch { return null; }
  }
  if (path.isAbsolute(candidate)) return path.resolve(candidate);
  if (/^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+)/.test(candidate)) {
    return candidate.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  }
  return null;
}

function normalizeIncomingWorkspace(value) {
  if (typeof value !== 'string' || value.length > 4096) return null;
  const candidate = value.trim();
  if (!candidate || candidate.startsWith('file://')) return null;
  // Permit POSIX absolute paths and Windows drive/UNC paths in payloads from other platforms.
  if (!path.isAbsolute(candidate) && !/^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+)/.test(candidate) && !candidate.startsWith('/')) return null;
  return candidate.replace(/[\\/]+$/, '') || candidate;
}

function scopePath(scope) {
  if (typeof scope === 'string') return normalizeWorkspace(scope);
  if (!scope || typeof scope !== 'object') return null;
  return normalizeWorkspace(scope.workspace ?? scope.projectRoot ?? scope.root ?? scope.path ?? null);
}

function pathKey(value) {
  const text = String(value);
  if (/^(?:[A-Za-z]:[\\/]|\\\\)/.test(text)) return text.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const resolved = path.posix.normalize(text.replace(/\\/g, '/'));
  return resolved === '/' ? resolved : resolved.replace(/\/+$/, '');
}

function sameWorkspace(left, right) {
  return pathKey(left) === pathKey(right);
}

function workspaceMatches(candidate, scope) {
  const workspace = normalizeWorkspace(candidate);
  const active = scopePath(scope);
  if (!workspace || !active) return false;
  const base = pathKey(active);
  const current = pathKey(workspace);
  return current === base || current.startsWith(base === '/' ? '/' : `${base}/`);
}

function nestedValues(value, wantedKeys, maxDepth = 8) {
  const found = [];
  const visit = (node, depth) => {
    if (!node || typeof node !== 'object' || depth > maxDepth) return;
    for (const [key, child] of Object.entries(node)) {
      if (wantedKeys.has(key.toLowerCase())) found.push(child);
      if (child && typeof child === 'object') visit(child, depth + 1);
    }
  };
  visit(value, 0);
  return found;
}

const WORKSPACE_KEYS = new Set([
  'cwd', 'workingdirectory', 'workspacepath', 'projectpath', 'repositorypath', 'repo_path', 'workdir', 'workspace', 'projectroot', 'projectrootpath', 'working_directory', 'project_path', 'workspace_path',
]);
const ID_KEYS = new Set(['sessionid', 'session_id', 'conversationid', 'conversation_id', 'threadid', 'thread_id', 'chatid', 'chat_id']);
const PARENT_KEYS = new Set(['parentsessionid', 'parent_session_id', 'parentconversationid', 'parent_conversation_id', 'parentthreadid', 'parent_thread_id', 'parentid', 'parent_id']);
const TITLE_KEYS = new Set(['title', 'name', 'summary', 'displayname']);

function findString(rows, keys) {
  for (const row of rows) {
    for (const value of nestedValues(row, keys)) {
      if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 2000);
      if (value && typeof value === 'object') {
        for (const key of ['path', 'cwd', 'root', 'name', 'id']) {
          if (typeof value[key] === 'string' && value[key].trim()) return value[key].trim().slice(0, 2000);
        }
      }
    }
  }
  return null;
}

function workspaceFromRecords(rows) {
  const keys = new Set([...WORKSPACE_KEYS].map((key) => key.toLowerCase()));
  const directories = ['brain', 'session', 'workspace', 'project', 'metadata', 'context', 'environment', 'config'];
  const candidates = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const search = (node, depth = 0) => {
      if (!node || typeof node !== 'object' || Array.isArray(node) || depth > 4) return;
      for (const [key, value] of Object.entries(node)) {
        if (keys.has(key.toLowerCase())) candidates.push(value);
        if (directories.includes(key.toLowerCase()) && value && typeof value === 'object') search(value, depth + 1);
      }
    };
    search(row);
  }
  for (const value of candidates) {
    const found = normalizeWorkspace(typeof value === 'string' ? value : value?.path ?? value?.cwd ?? value?.root);
    if (found) return found;
  }
  return null;
}

function deriveWorkspace(rows, root, filePath, activeScope, { topLevelOnly = false } = {}) {
  const configured = normalizeWorkspace(root.workspace);
  if (configured) return configured;
  const fromData = workspaceFromRecords(topLevelOnly ? rows.slice(0, 1) : rows);
  if (fromData) return fromData;
  const active = scopePath(activeScope);
  // A project-local session store can be safely associated with its containing active workspace.
  if (active && inside(pathKey(active), pathKey(filePath))) return active;
  return null;
}

function sessionId(rows, filePath, rootPath) {
  const found = findString(rows, ID_KEYS);
  if (found) return found;
  const relative = path.relative(rootPath, filePath).replaceAll(path.sep, '/');
  const basename = path.basename(filePath).replace(/\.(?:jsonl|ndjson|json|log)$/i, '');
  return `${inferKind(rootPath)}:${relative || basename}`.slice(0, 500);
}

function parseFileContent(content, ext, limits) {
  const records = [];
  const warnings = [];
  if (ext === '.jsonl' || ext === '.ndjson' || ext === '.log') {
    for (const [index, line] of content.split(/\r?\n/).entries()) {
      if (!line.trim()) continue;
      if (Buffer.byteLength(line, 'utf8') > limits.maxLineBytes) {
        warnings.push(`oversized line ${index + 1} skipped`);
        continue;
      }
      try {
        records.push(JSON.parse(line));
      } catch {
        // Logs can contain plain text lines; preserve bounded text for search without interpreting it.
        if (ext === '.log' && line.length <= MAX_TEXT_LENGTH) records.push({ type: 'log', text: line });
        else warnings.push(`malformed JSON line ${index + 1} skipped`);
      }
      if (records.length >= limits.maxMessagesPerSession) break;
    }
  } else {
    try {
      const value = JSON.parse(content);
      if (Array.isArray(value)) records.push(...value.slice(0, limits.maxMessagesPerSession));
      else if (value && typeof value === 'object') {
        const messageList = value.messages ?? value.events ?? value.turns;
        if (Array.isArray(messageList)) records.push(...messageList.slice(0, limits.maxMessagesPerSession));
        records.push(value);
      }
    } catch {
      warnings.push('malformed JSON skipped');
    }
  }
  return { records, warnings };
}

function isCandidateFile(name, ancestors, rootKind) {
  const lower = name.toLowerCase();
  if (lower === 'transcript.jsonl' || lower === 'plan.json') return true;
  if (/\.(?:jsonl|ndjson)$/.test(lower)) return true;
  if (/\.(?:json|log)$/.test(lower) && /(?:session|conversation|transcript|worker|agent)/.test(lower)) return true;
  if (/\.(?:json|log)$/.test(lower) && (rootKind === 'swarm' || rootKind === 'teamwork' || ancestors.some((part) => /swarm|teamwork|subagent|worker/i.test(part)))) return true;
  return false;
}

function collectPlanSessions(plan, planId, planWorkspace = null) {
  const workers = [];
  let visited = 0;
  const visit = (node, parentId = planId, depth = 0) => {
    if (!node || typeof node !== 'object' || depth > 10 || visited >= 10000) return;
    visited += 1;
    if (Array.isArray(node)) {
      for (const child of node.slice(0, 2000)) visit(child, parentId, depth + 1);
      return;
    }
    const looksWorker = ['worker', 'agent', 'subagent', 'sub_agent', 'workerid', 'agentid', 'worker_id', 'agent_id'].some((key) => key in node) ||
      (typeof (node.id ?? node.workerId ?? node.agentId) === 'string' && ('log' in node || 'logPath' in node || 'transcript' in node || 'logs' in node)) ||
      (typeof node.name === 'string' && ('status' in node || 'log' in node || 'logPath' in node || 'transcript' in node));
    if (looksWorker) {
      const id = String(node.id ?? node.workerId ?? node.agentId ?? node.name ?? `worker-${workers.length + 1}`).slice(0, 500);
      const rawParent = node.parentId ?? node.parentSessionId ?? parentId ?? '';
      const workerParent = String(rawParent) === planId || String(rawParent).startsWith('worker:') ? String(rawParent) : (rawParent ? `worker:${rawParent}` : null);
      const workerWorkspace = normalizeWorkspace(node.workspace ?? node.cwd ?? node.projectPath ?? node.projectRoot ?? node.worktreePath ?? null) ?? planWorkspace;
      workers.push({
        id: `worker:${id}`,
        source: 'swarm-plan',
        kind: 'worker',
        parentId: workerParent,
        title: String(node.name ?? node.title ?? id).slice(0, 2000),
        workspace: workerWorkspace,
        messages: Array.isArray(node.logs) ? node.logs.slice(0, 500) : [],
        metadata: redactSecrets(Object.fromEntries(['status', 'engine', 'model', 'startedAt', 'updatedAt', 'completedAt'].filter((key) => node[key] !== undefined).map((key) => [key, node[key]]))),
      });
    }
    for (const [key, value] of Object.entries(node)) {
      if (value && typeof value === 'object') visit(value, looksWorker ? `worker:${node.id ?? node.name ?? ''}` : parentId, depth + 1);
    }
  };
  visit(plan);
  return workers;
}

async function readWorkerLogSessions(plan, planFile, safeRoot, planId, planWorkspace, limits) {
  const references = [];
  const visitedPaths = new Set();
  let nodes = 0;
  const collect = (node, depth = 0, inheritedWorkspace = planWorkspace) => {
    if (!node || typeof node !== 'object' || depth > 10 || nodes >= 10000) return;
    nodes += 1;
    if (Array.isArray(node)) {
      for (const child of node.slice(0, 2000)) collect(child, depth + 1, inheritedWorkspace);
      return;
    }
    const isWorker = ['worker', 'agent', 'subagent', 'sub_agent', 'workerid', 'agentid', 'worker_id', 'agent_id'].some((key) => key in node) ||
      (typeof (node.id ?? node.workerId ?? node.agentId) === 'string' && ('log' in node || 'logPath' in node || 'transcript' in node || 'logs' in node)) ||
      (typeof node.name === 'string' && ('status' in node || 'log' in node || 'logPath' in node || 'transcript' in node));
    const nodeWorkspace = normalizeWorkspace(node.workspace ?? node.cwd ?? node.projectPath ?? node.projectRoot ?? node.worktreePath ?? null);
    const currentWorkspace = nodeWorkspace ?? inheritedWorkspace;
    if (isWorker) {
      const workerId = String(node.id ?? node.workerId ?? node.agentId ?? node.name ?? '').slice(0, 500);
      for (const key of ['log', 'logPath', 'log_file', 'logFile', 'transcript', 'transcriptPath', 'workerLog', 'worker_log']) {
        const value = node[key];
        if (typeof value !== 'string' || !/\.(?:jsonl|ndjson|json|log)$/i.test(value) || value.length > 4096 || value.startsWith('file://')) continue;
        const candidate = path.isAbsolute(value) ? path.resolve(value) : path.resolve(path.dirname(planFile), value);
        if (inside(safeRoot, candidate)) references.push({ workerId, candidate, workspace: currentWorkspace });
      }
    }
    for (const value of Object.values(node)) if (value && typeof value === 'object') collect(value, depth + 1, currentWorkspace);
  };
  collect(plan);
  const sessions = [];
  const warnings = [];
  let totalBytes = 0;
  for (const { workerId, candidate, workspace } of references) {
    if (!workerId || visitedPaths.has(candidate) || sessions.length >= 100 || totalBytes >= Math.min(limits.maxTotalBytes, 4 * 1024 * 1024)) continue;
    visitedPaths.add(candidate);
    let realFile;
    try { realFile = await realpath(candidate); } catch { continue; }
    if (!inside(safeRoot, realFile)) {
      warnings.push('worker log outside root skipped');
      continue;
    }
    let handle;
    let content;
    try {
      handle = await open(realFile, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const stat = await handle.stat();
      if (!stat.isFile() || stat.size > limits.maxFileBytes || totalBytes + stat.size > Math.min(limits.maxTotalBytes, 4 * 1024 * 1024)) continue;
      const buffer = Buffer.alloc(limits.maxFileBytes + 1);
      let offset = 0;
      while (offset < buffer.length) {
        const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
        if (!bytesRead) break;
        offset += bytesRead;
      }
      if (offset > limits.maxFileBytes) continue;
      content = buffer.subarray(0, offset).toString('utf8');
    } catch { continue; }
    finally {
      if (handle) {
        try { await handle.close(); } catch { warnings.push('worker log handle close failed'); }
      }
    }
    totalBytes += Buffer.byteLength(content, 'utf8');
    const parsed = parseFileContent(content, path.extname(realFile).toLowerCase(), limits);
    warnings.push(...parsed.warnings);
    if (!parsed.records.length) continue;
    sessions.push({
      id: `worker-log:${workerId}:${path.basename(realFile)}`,
      source: 'swarm-worker-log',
      kind: 'worker-log',
      parentId: `worker:${workerId}`,
      title: path.basename(realFile),
      workspace,
      messages: redactSecrets(parsed.records.slice(0, limits.maxMessagesPerSession)),
      metadata: { file: path.relative(safeRoot, realFile) },
    });
  }
  return { sessions, warnings, totalBytes, filesVisited: visitedPaths.size };
}

function lineage(sessions) {
  const ids = new Set(sessions.map((item) => item.id));
  const edges = [];
  const children = new Map();
  for (const session of sessions) {
    if (session.parentId && ids.has(session.parentId) && session.parentId !== session.id) {
      edges.push({ parentId: session.parentId, childId: session.id });
      const list = children.get(session.parentId) ?? [];
      list.push(session.id);
      children.set(session.parentId, list);
    }
  }
  const normalized = sessions.map((item) => ({ ...item, childIds: [...(children.get(item.id) ?? [])] }));
  return { sessions: normalized, lineage: { edges, rootIds: normalized.filter((item) => !item.parentId || !ids.has(item.parentId)).map((item) => item.id) } };
}

function fileWorkspaceInferred(file, scope) {
  const active = scopePath(scope);
  return active && inside(pathKey(active), pathKey(file)) ? active : null;
}

/** Index configured local roots. Missing, malformed, oversized, and inaccessible files are skipped safely. */
export async function indexSessions(options = {}) {
  const limits = mergeLimits(options.limits);
  const roots = normalizeRoots(options.roots);
  const activeScope = options.workspace ?? options.projectRoot ?? null;
  const sessions = [];
  const warnings = [];
  let filesVisited = 0;
  let directoriesVisited = 0;
  let totalBytes = 0;
  for (const root of roots) {
    let rootStat;
    let safeRoot;
    try {
      rootStat = await lstat(root.path);
      if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) continue;
      safeRoot = await realpath(root.path);
    } catch { continue; }
    const walk = async (directory, depth, ancestors) => {
      if (depth > limits.maxDepth || filesVisited >= limits.maxFiles || directoriesVisited >= limits.maxDirectories || sessions.length >= limits.maxSessions) return;
      directoriesVisited += 1;
      let entries;
      try { entries = await readdir(directory, { withFileTypes: true }); } catch { return; }
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (filesVisited >= limits.maxFiles || directoriesVisited >= limits.maxDirectories || sessions.length >= limits.maxSessions || totalBytes >= limits.maxTotalBytes) return;
        const absolute = path.resolve(directory, entry.name);
        if (!inside(safeRoot, absolute)) continue;
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          if (depth < limits.maxDepth && !entry.name.startsWith('.git')) await walk(absolute, depth + 1, [...ancestors, entry.name]);
          continue;
        }
        if (!entry.isFile() || !isCandidateFile(entry.name, ancestors, root.kind)) continue;
        const realFile = await realpath(absolute).catch(() => null);
        if (!realFile || !inside(safeRoot, realFile)) {
          warnings.push(`path escaped root: ${path.relative(safeRoot, absolute)}`);
          continue;
        }
        const fileStat = await lstat(realFile).catch(() => null);
        if (!fileStat || !fileStat.isFile() || fileStat.isSymbolicLink()) continue;
        filesVisited += 1;
        let stat;
        try { stat = await lstat(absolute); } catch { continue; }
        if (stat.isSymbolicLink() || stat.size > limits.maxFileBytes || totalBytes + stat.size > limits.maxTotalBytes) {
          warnings.push(`bounded file skipped: ${path.relative(safeRoot, absolute)}`);
          continue;
        }
        let content;
        let handle;
        try {
          handle = await open(realFile, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
          const openedStat = await handle.stat();
          if (!openedStat.isFile() || openedStat.size > limits.maxFileBytes || totalBytes + openedStat.size > limits.maxTotalBytes) continue;
          const buffer = Buffer.alloc(limits.maxFileBytes + 1);
          let offset = 0;
          while (offset < buffer.length) {
            const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
            if (!bytesRead) break;
            offset += bytesRead;
          }
          if (offset > limits.maxFileBytes || totalBytes + offset > limits.maxTotalBytes) {
            warnings.push(`bounded file skipped: ${path.relative(safeRoot, absolute)}`);
            continue;
          }
          content = buffer.subarray(0, offset).toString('utf8');
        } catch { continue; }
        finally {
          if (handle) {
            try { await handle.close(); } catch { warnings.push(`could not close file handle: ${path.relative(safeRoot, absolute)}`); }
          }
        }
        const ext = path.extname(entry.name).toLowerCase();
        const parsed = parseFileContent(content, ext, limits);
        warnings.push(...parsed.warnings.map((warning) => `${path.relative(safeRoot, absolute)}: ${warning}`));
        if (!parsed.records.length) continue;
        const rows = ext === '.jsonl' || ext === '.ndjson' || ext === '.log' ? parsed.records : [parsed.records.at(-1)].filter(Boolean);
        const headerRows = rows.slice(0, 1);
        const isPlan = entry.name.toLowerCase() === 'plan.json';
        const id = isPlan ? (findString(headerRows, new Set(['planid', 'id', 'sessionid'])) ?? sessionId(headerRows, absolute, safeRoot)) : sessionId(headerRows, absolute, safeRoot);
        const rawParent = isPlan ? null : findString(rows, PARENT_KEYS);
        const rawTitle = isPlan ? findString(headerRows, new Set(['title', 'name'])) : findString(headerRows, TITLE_KEYS);
        const workspace = deriveWorkspace(headerRows, root, absolute, activeScope, { topLevelOnly: isPlan }) ?? fileWorkspaceInferred(absolute, activeScope);
        const sourceKind = isPlan ? 'swarm-plan' : root.kind;
        const primary = {
          id,
          source: sourceKind,
          kind: isPlan ? 'plan' : 'session',
          parentId: rawParent,
          title: rawTitle ?? path.basename(path.dirname(absolute)) ?? id,
          workspace,
          // A plan can contain workers from several projects; never replicate its raw aggregate.
          messages: isPlan ? [] : redactSecrets(rows.slice(0, limits.maxMessagesPerSession)),
          metadata: redactSecrets({ file: path.relative(safeRoot, absolute), rootKind: root.kind }),
        };
        sessions.push(primary);
        if (sourceKind === 'swarm-plan') {
          const plan = rows.find((row) => row && typeof row === 'object') ?? {};
          sessions.push(...collectPlanSessions(plan, id, workspace));
          const workerLogs = await readWorkerLogSessions(plan, absolute, safeRoot, id, workspace, limits);
          sessions.push(...workerLogs.sessions);
          filesVisited += workerLogs.filesVisited;
          totalBytes += workerLogs.totalBytes;
          warnings.push(...workerLogs.warnings);
        }
      }
    };
    await walk(safeRoot, 0, []);
  }
  // Deduplicate repeated plan/session references by stable ID; prefer the first deterministic discovery.
  const unique = [...new Map(sessions.map((item) => [item.id, item])).values()].slice(0, limits.maxSessions);
  const graph = lineage(unique);
  return redactSecrets({ version: SESSION_TREE_VERSION, rootsScanned: roots.length, filesVisited: Math.min(filesVisited, limits.maxFiles), directoriesVisited: Math.min(directoriesVisited, limits.maxDirectories), totalBytes: Math.min(totalBytes, limits.maxTotalBytes), ...graph, warnings: warnings.slice(0, 500) });
}

/** Case-insensitive local search over indexed session content; returns bounded excerpts. */
export function searchSessions(input, query, options = {}) {
  if (typeof query !== 'string' || !query.trim()) throw new TypeError('query must be a non-empty string');
  const sessions = Array.isArray(input) ? input : input?.sessions;
  if (!Array.isArray(sessions)) throw new TypeError('sessions must be an array or an index result');
  const limit = Number.isSafeInteger(options.limit) && options.limit > 0 ? Math.min(options.limit, 1000) : 100;
  const needle = query.trim().toLowerCase();
  const results = [];
  for (const session of sessions) {
    const safeSession = redactSecrets(session);
    const text = JSON.stringify(safeSession).toLowerCase();
    const position = text.indexOf(needle);
    if (position < 0) continue;
    results.push({
      id: safeSession.id,
      source: safeSession.source,
      title: safeSession.title,
      parentId: safeSession.parentId ?? null,
      workspace: safeSession.workspace ?? null,
      excerpt: redactSecrets(text.slice(Math.max(0, position - 100), Math.min(text.length, position + needle.length + 180))),
    });
    if (results.length >= limit) break;
  }
  return results;
}

const MAX_WIRE_BYTES = 65_536;

function isLineageReference(key) {
  // Include sourceSessionId, parent_thread_id, children_ids, etc., not message.id or peerId.
  const name = key.toLowerCase().replace(/[^a-z]/g, '');
  return /(?:parent|child|children|root|session|conversation|thread|chat|worker|plan)ids?$/.test(name) ||
    /^(?:parent|child).*ids?$/.test(name);
}

function scopedSessions(sessions, active, maxSessions, budget = Infinity) {
  const selected = [];
  for (const session of sessions) {
    if (typeof session?.id !== 'string' || !session.id || !workspaceMatches(session.workspace, active)) continue;
    const { sourceFile: _sourceFile, absolutePath: _absolutePath, ...shareable } = session;
    const safe = redactSecrets(shareable);
    if (typeof safe.parentId !== 'string') safe.parentId = null;
    if (!Array.isArray(safe.childIds)) safe.childIds = [];
    if (Number.isFinite(budget)) {
      // Skip an impossible tail before repeatedly serializing a large index.
      // Even a one-character ID can be shorter on the wire than null.
      const minimum = JSON.stringify(safe, (key, value) => {
        if (!isLineageReference(key)) return value;
        return Array.isArray(value) ? [] : '';
      });
      budget -= Buffer.byteLength(minimum, 'utf8') + (selected.length ? 1 : 0);
      if (budget < 0) break;
    }
    selected.push(safe);
    if (selected.length === maxSessions) break;
  }
  return selected;
}

// Only walk the depth/node-bounded private copies from redactSecrets. As the
// retained prefix shrinks, removed references can never become valid again.
function scrubLineageReferences(sessions) {
  const includedIds = new Set(sessions.map((session) => session.id));
  const retained = (id) => typeof id === 'string' && includedIds.has(id);
  function scrub(value) {
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) return value.forEach(scrub);
    for (const [key, child] of Object.entries(value)) {
      if (!isLineageReference(key)) scrub(child);
      else if (Array.isArray(child)) value[key] = child.filter(retained);
      else if (!retained(child)) value[key] = null;
    }
  }
  sessions.forEach(scrub);
}

/** Build P2P data only from sessions explicitly associated with the active workspace (or nested paths). */
export function buildScopedPayload(indexOrSessions, scope, options = {}) {
  const sessions = Array.isArray(indexOrSessions) ? indexOrSessions : indexOrSessions?.sessions;
  if (!Array.isArray(sessions)) throw new TypeError('sessions must be an array or an index result');
  const active = scopePath(scope);
  if (!active) throw new TypeError('an absolute active workspace/project scope is required');
  const maxSessions = Number.isSafeInteger(options.maxSessions) && options.maxSessions > 0 ? Math.min(options.maxSessions, 2000) : 1000;
  const maxBytes = Number.isSafeInteger(options.maxBytes) && options.maxBytes > 0 ? Math.min(options.maxBytes, MAX_WIRE_BYTES) : MAX_WIRE_BYTES;
  const selected = scopedSessions(sessions, active, maxSessions, maxBytes);
  const envelope = {
    type: 'session-tree-sync',
    version: SESSION_TREE_VERSION,
    scope: active,
    createdAt: new Date().toISOString(),
    sessions: selected,
  };
  for (;;) {
    scrubLineageReferences(selected);
    const payload = redactSecrets(envelope, { maxNodes: MAX_WIRE_BYTES });
    if (Buffer.byteLength(JSON.stringify(payload), 'utf8') <= maxBytes) return payload;
    if (!selected.length) throw new Error('payload metadata exceeds maxBytes');
    selected.pop();
  }
}

/** Validate a received P2P payload, require an exact active-scope match, and drop all out-of-scope sessions. */
export function importScopedPayload(payload, scope, options = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || payload.type !== 'session-tree-sync' || payload.version !== SESSION_TREE_VERSION || !Array.isArray(payload.sessions)) {
    throw new TypeError('invalid session-tree-sync payload');
  }
  const active = scopePath(scope);
  const payloadScope = normalizeIncomingWorkspace(payload.scope);
  if (!active || !payloadScope || !sameWorkspace(active, payloadScope)) throw new Error('payload scope does not match the active workspace');
  const maxSessions = Number.isSafeInteger(options.maxSessions) && options.maxSessions > 0 ? Math.min(options.maxSessions, 2000) : 1000;
  const candidates = scopedSessions(payload.sessions.slice(0, maxSessions), active, maxSessions);
  // Apply the aggregate node limit before deriving the ID set, not after building
  // the graph. A valid wire payload can contain more than 20,000 tiny objects.
  const safe = redactSecrets({
    type: 'session-tree-sync',
    version: SESSION_TREE_VERSION,
    scope: active,
    createdAt: typeof payload.createdAt === 'string' ? payload.createdAt.slice(0, 100) : null,
    sessions: candidates,
  }, { maxNodes: MAX_WIRE_BYTES });
  const sessions = safe.sessions.filter((session) => typeof session?.id === 'string' && workspaceMatches(session.workspace, active));
  scrubLineageReferences(sessions);
  return { ...safe, ...lineage(sessions) };
}

async function readBoundedJson(file, maxBytes = 8 * 1024 * 1024) {
  const absolute = path.resolve(file);
  const stat = await lstat(absolute);
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxBytes) throw new Error('input file is not a regular bounded file');
  const handle = await open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const openedStat = await handle.stat();
    if (!openedStat.isFile() || openedStat.size > maxBytes) throw new Error('input file is not a regular bounded file');
    const buffer = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset > maxBytes) throw new Error('input file is not a regular bounded file');
    return JSON.parse(buffer.subarray(0, offset).toString('utf8'));
  } finally {
    await handle.close();
  }
}

function helpText() {
  return [
    'session-tree-sync — bounded local session indexing and project-scoped P2P JSON',
    '',
    'Usage:',
    '  node session-tree-sync.mjs index [--root DIR ...] [--workspace DIR]',
    '  node session-tree-sync.mjs search --query TEXT [--root DIR ...] [--workspace DIR]',
    '  node session-tree-sync.mjs export --workspace DIR [--root DIR ...]',
    '  node session-tree-sync.mjs import --input FILE --workspace DIR',
    '',
    'Roots may also be set with SESSION_TREE_ROOTS using the platform path separator.',
    'Defaults include Antigravity, Claude Code, Codex, Qoder, Qwen, and Hermes session roots.',
    'All commands emit JSON; export/import require an explicit active workspace scope.',
  ].join('\n');
}

function parseArgs(argv) {
  let command = 'help';
  let rest = argv;
  if (argv[0] === 'index' || argv[0] === 'search' || argv[0] === 'export' || argv[0] === 'import' || argv[0] === 'help') {
    [command, ...rest] = argv;
  }
  const options = { roots: [] };
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--help' || arg === '-h') { options.help = true; continue; }
    if (arg === '--root') { if (!rest[i + 1]) throw new Error('--root requires a directory'); options.roots.push(rest[++i]); continue; }
    if (arg === '--roots') { if (!rest[i + 1]) throw new Error('--roots requires a path list'); options.roots.push(...rest[++i].split(path.delimiter).filter(Boolean)); continue; }
    if (arg === '--workspace' || arg === '--project') { if (!rest[i + 1]) throw new Error(`${arg} requires a directory`); options.workspace = rest[++i]; continue; }
    if (arg === '--query') { if (!rest[i + 1]) throw new Error('--query requires text'); options.query = rest[++i]; continue; }
    if (arg === '--input') { if (!rest[i + 1]) throw new Error('--input requires a file'); options.input = rest[++i]; continue; }
    throw new Error(`unknown argument: ${arg}`);
  }
  return { command, options };
}

async function main(argv) {
  const { command, options } = parseArgs(argv);
  if (argv[0] === '--help' || argv[0] === '-h') options.help = true;
  if (options.help || command === 'help') {
    process.stdout.write(`${JSON.stringify({ help: helpText() })}\n`);
    return;
  }
  if (!['index', 'search', 'export', 'import'].includes(command)) throw new Error(`unknown command: ${command}`);
  if (command === 'import') {
    if (!options.input || !options.workspace) throw new Error('import requires --input and --workspace');
    const payload = await readBoundedJson(options.input);
    process.stdout.write(`${JSON.stringify(importScopedPayload(payload, options.workspace))}\n`);
    return;
  }
  const roots = options.roots.length ? options.roots.map((root) => ({ path: root })) :
    process.env.SESSION_TREE_ROOTS ? process.env.SESSION_TREE_ROOTS.split(path.delimiter).filter(Boolean).map((root) => ({ path: root })) : undefined;
  const index = await indexSessions({ roots, workspace: options.workspace });
  if (command === 'search') {
    if (!options.query) throw new Error('search requires --query');
    process.stdout.write(`${JSON.stringify({ version: SESSION_TREE_VERSION, results: searchSessions(index, options.query) })}\n`);
  } else if (command === 'export') {
    if (!options.workspace) throw new Error('export requires --workspace');
    process.stdout.write(`${JSON.stringify(buildScopedPayload(index, options.workspace))}\n`);
  } else {
    process.stdout.write(`${JSON.stringify(index)}\n`);
  }
}

const scriptPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
const isMain = scriptPath && pathToFileURL(scriptPath).href === import.meta.url;
if (isMain && process.env.NODE_TEST_CONTEXT && process.argv.length === 2) {
  // Run only via `node --test plugin/scripts/session-tree-sync.mjs`, never on import.
  const { test } = await import('node:test');
  const { default: assert } = await import('node:assert/strict');
  const workspace = path.resolve('test-project');
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), 'utf8');

  test('size evictions recheck all references without evicting the newly fitting prefix', () => {
    const sessions = [
      { id: 'worker:a', workspace, parentId: 'omitted-plan', childIds: ['b', 'omitted-worker'],
        messages: [{ parent_id: 'omitted-plan', children_ids: ['b', 'omitted-worker'] }],
        handoff: { source_session_id: 'omitted-worker', targetSessionId: 'b' } },
      { id: 'b', workspace, parentId: 'worker:a' },
      { id: 'omitted-plan', workspace },
      { id: 'omitted-worker', workspace },
    ];
    const maxBytes = bytes(buildScopedPayload(sessions.slice(0, 2), workspace));
    const payload = buildScopedPayload(sessions, workspace, { maxBytes });
    assert.equal(bytes(payload), maxBytes);
    assert.deepEqual(payload.sessions.map((s) => s.id), ['worker:a', 'b']);
    const [worker] = payload.sessions;
    assert.equal(worker.parentId, null);
    assert.deepEqual(worker.childIds, ['b']);
    assert.deepEqual(worker.messages, [{ parent_id: null, children_ids: ['b'] }]);
    assert.deepEqual(worker.handoff, { source_session_id: null, targetSessionId: 'b' });
    assert.equal(sessions[0].parentId, 'omitted-plan');
  });

  test('scope filtering scrubs nested messages and handoffs on export and untrusted import', () => {
    let nested = { parent_thread_id: 'outside' };
    for (let i = 0; i < 55; i++) nested = { nested };
    const sessions = [
      { id: 'a', workspace, parentId: 'outside', parent_id: 'outside', children_ids: ['b', 'outside'],
        messages: [{ id: 'message', handoff: [{ parentSessionId: 'outside', child_id: 'outside',
          session_ids: ['b', 'outside'], metadata: nested }] }] },
      { id: 'b', workspace, parentId: 'a' },
      { id: 'outside', workspace: `${workspace}-other` },
    ];
    const sent = buildScopedPayload(sessions, workspace);
    const received = importScopedPayload({ ...sent, sessions }, workspace);
    for (const payload of [sent, received]) {
      assert.equal(JSON.stringify(payload).includes('outside'), false);
      assert.deepEqual(payload.sessions[0].children_ids, ['b']);
      assert.equal(payload.sessions[0].messages[0].id, 'message');
      assert.deepEqual(payload.sessions[0].messages[0].handoff[0].session_ids, ['b']);
    }
    assert.deepEqual(received.lineage.edges, [{ parentId: 'a', childId: 'b' }]);
  });

  test('dense in-budget messages do not displace retained IDs or imported lineage', () => {
    const sent = buildScopedPayload([
      { id: 'a', workspace, parentId: 'c', messages: Array.from({ length: 10_100 }, () => ({})) },
      { id: 'b', workspace, messages: Array.from({ length: 10_100 }, () => ({})) },
      { id: 'c', workspace },
    ], workspace);
    const received = importScopedPayload(sent, workspace);
    assert.deepEqual(received.sessions.map((s) => s.id), ['a', 'b', 'c']);
    assert.deepEqual(received.lineage.edges, [{ parentId: 'c', childId: 'a' }]);
  });

  test('redaction expansion counts toward both the session and metadata budgets', () => {
    const session = { id: 'a', workspace, handoff: { secret: '' } };
    const full = buildScopedPayload([session], workspace);
    assert.equal(full.sessions[0].handoff.secret, '[REDACTED]');
    assert.equal(buildScopedPayload([session], workspace, { maxBytes: bytes(full) - 1 }).sessions.length, 0);
    const scope = path.join(workspace, 'secret=x');
    const maxBytes = bytes(buildScopedPayload([], scope)) - 1;
    assert.throws(() => buildScopedPayload([], scope, { maxBytes }), /metadata exceeds maxBytes/);
  });

  test('the 65,536-byte UTF-8 wire cap includes the envelope and cannot be raised', () => {
    const session = { id: 'a', workspace, text: 'é' };
    session.text += 'x'.repeat(65_536 - bytes(buildScopedPayload([session], workspace)));
    assert.equal(bytes(buildScopedPayload([session], workspace)), 65_536);
    session.text += 'x';
    for (const options of [{}, { maxBytes: 8 * 1024 * 1024 }]) {
      const payload = buildScopedPayload([session], workspace, options);
      assert.ok(bytes(payload) <= 65_536);
      assert.equal(payload.sessions.length, 0);
    }
  });
} else if (isMain) {
  main(process.argv.slice(2)).catch((error) => {
    process.stdout.write(`${JSON.stringify({ error: redactSecrets(error instanceof Error ? error.message : String(error)) })}\n`);
    process.exitCode = 1;
  });
}
