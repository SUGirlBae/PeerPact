#!/usr/bin/env node
// Clean-room orchestration primitives for projects, isolated worktrees,
// quota handoffs, and permission-aware hooks. Node.js standard library only.

import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { lstatSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const HARNESS_STATE_VERSION = 1;
export const DEFAULT_QUOTA_URL = 'http://127.0.0.1:24180/api/v1/overview';
export const DEFAULT_QUOTA_TIMEOUT_MS = 800;
export const PERMISSION_MODES = Object.freeze([
  'auto',
  'accept_edits',
  'read_only',
  'strict_lease',
]);

const ACTION_ALIASES = Object.freeze({ edit: 'write', shell: 'execute', hook: 'hooks' });
const hasOwn = (object, key) => Object.prototype.hasOwnProperty.call(object, key);

function object(value, label = 'value') {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be a plain object`);
  }
  return value;
}

function clone(value) {
  return value === undefined ? undefined : structuredClone(value);
}

function text(value, fallback, label) {
  const result = value === undefined ? fallback : value;
  if (typeof result !== 'string' || result.length > 10000 || /[\0\r\n]/.test(result)) {
    throw new TypeError(`${label} must be a single-line string of at most 10000 characters`);
  }
  return result;
}

function id(value, prefix) {
  const result = value === undefined ? `${prefix}-${randomUUID()}` : value;
  if (typeof result !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/.test(result)) {
    throw new TypeError(`${prefix} id must start alphanumeric and contain only letters, numbers, ., _, :, or -`);
  }
  return result;
}

function stringList(value, label) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || !item)) {
    throw new TypeError(`${label} must be an array of non-empty strings`);
  }
  return [...new Set(value)];
}

function inputObject(value, nameKey) {
  if (typeof value === 'string') return { [nameKey]: value };
  return object(value, `${nameKey} input`);
}

function timestamps(input) {
  const now = new Date().toISOString();
  return { createdAt: input.createdAt ?? now, updatedAt: input.updatedAt ?? now };
}

function dictionary() {
  return Object.create(null);
}

export function createOutcomeThread(value = {}) {
  const input = inputObject(value, 'title');
  return {
    id: id(input.id, 'thread'),
    title: text(input.title ?? input.name, '', 'outcome thread title'),
    outcome: text(input.outcome, '', 'outcome'),
    status: text(input.status, 'pending', 'outcome thread status'),
    taskIds: stringList(input.taskIds, 'outcome thread taskIds'),
    metadata: clone(input.metadata ?? {}),
    ...timestamps(input),
  };
}

export function createProject(value = {}) {
  const input = inputObject(value, 'name');
  return {
    id: id(input.id, 'project'),
    name: text(input.name ?? input.title, '', 'project name'),
    description: text(input.description, '', 'project description'),
    status: text(input.status, 'active', 'project status'),
    goalIds: stringList(input.goalIds, 'project goalIds'),
    metadata: clone(input.metadata ?? {}),
    ...timestamps(input),
  };
}

export function createGoal(value = {}) {
  const input = inputObject(value, 'title');
  return {
    id: id(input.id, 'goal'),
    projectId: input.projectId ?? null,
    title: text(input.title ?? input.name, '', 'goal title'),
    description: text(input.description, '', 'goal description'),
    status: text(input.status, 'pending', 'goal status'),
    planIds: stringList(input.planIds, 'goal planIds'),
    metadata: clone(input.metadata ?? {}),
    ...timestamps(input),
  };
}

export function createPlan(value = {}) {
  const input = inputObject(value, 'title');
  return {
    id: id(input.id, 'plan'),
    goalId: input.goalId ?? null,
    title: text(input.title ?? input.name, '', 'plan title'),
    description: text(input.description, '', 'plan description'),
    status: text(input.status, 'pending', 'plan status'),
    outcomeThreads: (input.outcomeThreads ?? []).map(createOutcomeThread),
    taskIds: stringList(input.taskIds, 'plan taskIds'),
    metadata: clone(input.metadata ?? {}),
    ...timestamps(input),
  };
}

export function createTask(value = {}) {
  const input = inputObject(value, 'title');
  return {
    id: id(input.id, 'task'),
    planId: input.planId ?? null,
    outcomeThreadId: input.outcomeThreadId ?? null,
    title: text(input.title ?? input.name, '', 'task title'),
    description: text(input.description, '', 'task description'),
    status: text(input.status, 'pending', 'task status'),
    dependsOn: stringList(input.dependsOn, 'task dependsOn'),
    subAgentIds: stringList(input.subAgentIds, 'task subAgentIds'),
    metadata: clone(input.metadata ?? {}),
    result: clone(input.result ?? null),
    ...timestamps(input),
  };
}

export function createSubAgent(value = {}) {
  const input = inputObject(value, 'name');
  return {
    id: id(input.id, 'agent'),
    taskId: input.taskId ?? null,
    name: text(input.name, '', 'sub-agent name'),
    engine: text(input.engine, '', 'sub-agent engine'),
    status: text(input.status, 'idle', 'sub-agent status'),
    worktreePath: input.worktreePath ?? null,
    quota: clone(input.quota ?? null),
    metadata: clone(input.metadata ?? {}),
    ...timestamps(input),
  };
}

function taskArray(tasks) {
  if (Array.isArray(tasks)) return tasks;
  if (tasks && typeof tasks === 'object') return Object.values(tasks);
  throw new TypeError('tasks must be an array or an object keyed by task id');
}

/** Return a cycle as [first, ..., first], or null when the graph is acyclic. */
export function detectTaskCycle(tasks) {
  const records = taskArray(tasks);
  const byId = new Map();
  for (const task of records) {
    object(task, 'task');
    if (typeof task.id !== 'string' || !task.id) throw new TypeError('every task requires an id');
    if (byId.has(task.id)) throw new Error(`duplicate task id: ${task.id}`);
    byId.set(task.id, task);
  }
  const state = new Map();
  const stack = [];
  const visit = (taskId) => {
    const mark = state.get(taskId) ?? 0;
    if (mark === 1) {
      const start = stack.indexOf(taskId);
      return [...stack.slice(start), taskId];
    }
    if (mark === 2) return null;
    state.set(taskId, 1);
    stack.push(taskId);
    for (const dependency of stringList(byId.get(taskId).dependsOn, `task ${taskId} dependsOn`)) {
      if (!byId.has(dependency)) continue;
      const cycle = visit(dependency);
      if (cycle) return cycle;
    }
    stack.pop();
    state.set(taskId, 2);
    return null;
  };
  for (const taskId of byId.keys()) {
    const cycle = visit(taskId);
    if (cycle) return cycle;
  }
  return null;
}

export function assertAcyclicTasks(tasks) {
  const cycle = detectTaskCycle(tasks);
  if (cycle) throw new Error(`task dependency cycle: ${cycle.join(' -> ')}`);
  return true;
}

export function getReadyTasks(tasks) {
  const records = taskArray(tasks);
  const byId = new Map(records.map((task) => [task.id, task]));
  return records.filter((task) => task.status === 'pending' && stringList(task.dependsOn, 'task dependsOn')
    .every((dependency) => byId.get(dependency)?.status === 'completed'));
}

function emptyState() {
  const now = new Date().toISOString();
  return {
    version: HARNESS_STATE_VERSION,
    projects: dictionary(),
    goals: dictionary(),
    plans: dictionary(),
    tasks: dictionary(),
    subAgents: dictionary(),
    activeProjectId: null,
    createdAt: now,
    updatedAt: now,
  };
}

export class HarnessState {
  constructor(snapshot = {}) {
    object(snapshot, 'harness state');
    const source = { ...emptyState(), ...clone(snapshot) };
    this.version = HARNESS_STATE_VERSION;
    for (const key of ['projects', 'goals', 'plans', 'tasks', 'subAgents']) {
      this[key] = Object.assign(dictionary(), source[key] ?? {});
    }
    this.activeProjectId = source.activeProjectId ?? null;
    this.createdAt = source.createdAt;
    this.updatedAt = source.updatedAt;
    assertAcyclicTasks(this.tasks);
  }

  static fromJSON(serialized) {
    return new HarnessState(JSON.parse(serialized));
  }

  _touch() {
    this.updatedAt = new Date().toISOString();
  }

  _require(collection, entityId, label) {
    const entity = this[collection][entityId];
    if (!entity) throw new Error(`unknown ${label}: ${entityId}`);
    return entity;
  }

  _insert(collection, entity, label) {
    if (hasOwn(this[collection], entity.id)) throw new Error(`duplicate ${label} id: ${entity.id}`);
    this[collection][entity.id] = entity;
    this._touch();
    return clone(entity);
  }

  addProject(value = {}) {
    const project = createProject(value);
    const result = this._insert('projects', project, 'project');
    if (!this.activeProjectId) this.activeProjectId = project.id;
    return result;
  }

  addGoal(projectId, value = {}) {
    this._require('projects', projectId, 'project');
    const goal = createGoal({ ...inputObject(value, 'title'), projectId });
    const result = this._insert('goals', goal, 'goal');
    this.projects[projectId].goalIds.push(goal.id);
    this._touch();
    return result;
  }

  addPlan(goalId, value = {}) {
    this._require('goals', goalId, 'goal');
    const plan = createPlan({ ...inputObject(value, 'title'), goalId });
    const result = this._insert('plans', plan, 'plan');
    this.goals[goalId].planIds.push(plan.id);
    this._touch();
    return result;
  }

  addOutcomeThread(planId, value = {}) {
    const plan = this._require('plans', planId, 'plan');
    const thread = createOutcomeThread(value);
    if (plan.outcomeThreads.some((item) => item.id === thread.id)) {
      throw new Error(`duplicate outcome thread id: ${thread.id}`);
    }
    plan.outcomeThreads.push(thread);
    this._touch();
    return clone(thread);
  }

  addTask(planId, value = {}) {
    const plan = this._require('plans', planId, 'plan');
    const task = createTask({ ...inputObject(value, 'title'), planId });
    if (task.outcomeThreadId && !plan.outcomeThreads.some((thread) => thread.id === task.outcomeThreadId)) {
      throw new Error(`unknown outcome thread: ${task.outcomeThreadId}`);
    }
    for (const dependencyId of task.dependsOn) {
      const dependency = this._require('tasks', dependencyId, 'task dependency');
      if (dependency.planId !== planId) throw new Error('task dependencies must belong to the same plan');
    }
    if (hasOwn(this.tasks, task.id)) throw new Error(`duplicate task id: ${task.id}`);
    this.tasks[task.id] = task;
    try {
      assertAcyclicTasks(this.tasks);
    } catch (error) {
      delete this.tasks[task.id];
      throw error;
    }
    plan.taskIds.push(task.id);
    if (task.outcomeThreadId) {
      plan.outcomeThreads.find((thread) => thread.id === task.outcomeThreadId).taskIds.push(task.id);
    }
    this._touch();
    return clone(task);
  }

  addTaskDependency(taskId, dependencyId) {
    const task = this._require('tasks', taskId, 'task');
    const dependency = this._require('tasks', dependencyId, 'task dependency');
    if (task.planId !== dependency.planId) throw new Error('task dependencies must belong to the same plan');
    if (task.dependsOn.includes(dependencyId)) return clone(task);
    task.dependsOn.push(dependencyId);
    try {
      assertAcyclicTasks(this.tasks);
    } catch (error) {
      task.dependsOn.pop();
      throw error;
    }
    this._touch();
    return clone(task);
  }

  addSubAgent(taskId, value = {}) {
    this._require('tasks', taskId, 'task');
    const agent = createSubAgent({ ...inputObject(value, 'name'), taskId });
    const result = this._insert('subAgents', agent, 'sub-agent');
    this.tasks[taskId].subAgentIds.push(agent.id);
    this._touch();
    return result;
  }

  get(kind, entityId) {
    const collections = {
      project: 'projects', goal: 'goals', plan: 'plans', task: 'tasks', subAgent: 'subAgents',
    };
    if (!collections[kind]) throw new Error(`unknown entity kind: ${kind}`);
    return clone(this._require(collections[kind], entityId, kind));
  }

  updateTask(taskId, patch = {}) {
    const task = this._require('tasks', taskId, 'task');
    object(patch, 'task patch');
    for (const key of ['title', 'description', 'status', 'metadata', 'result']) {
      if (hasOwn(patch, key)) task[key] = clone(patch[key]);
    }
    task.updatedAt = new Date().toISOString();
    this._touch();
    return clone(task);
  }

  setTaskStatus(taskId, status) {
    return this.updateTask(taskId, { status: text(status, '', 'task status') });
  }

  updateSubAgent(agentId, patch = {}) {
    const agent = this._require('subAgents', agentId, 'sub-agent');
    object(patch, 'sub-agent patch');
    for (const key of ['name', 'engine', 'status', 'worktreePath', 'quota', 'metadata']) {
      if (hasOwn(patch, key)) agent[key] = clone(patch[key]);
    }
    agent.updatedAt = new Date().toISOString();
    this._touch();
    return clone(agent);
  }

  readyTasks(planId) {
    if (planId !== undefined) this._require('plans', planId, 'plan');
    const tasks = Object.values(this.tasks).filter((task) => planId === undefined || task.planId === planId);
    return clone(getReadyTasks(tasks));
  }

  detectCycle(planId) {
    const tasks = Object.values(this.tasks).filter((task) => planId === undefined || task.planId === planId);
    return detectTaskCycle(tasks);
  }

  toJSON() {
    return clone({
      version: this.version,
      projects: this.projects,
      goals: this.goals,
      plans: this.plans,
      tasks: this.tasks,
      subAgents: this.subAgents,
      activeProjectId: this.activeProjectId,
      createdAt: this.createdAt,
      updatedAt: this.updatedAt,
    });
  }

  serialize(space = 0) {
    return JSON.stringify(this.toJSON(), null, space);
  }
}

export function createHarnessState(snapshot) {
  return new HarnessState(snapshot);
}

function safePath(value, cwd, label = 'path') {
  if (typeof value !== 'string' || !value || value.includes('\0')) {
    throw new TypeError(`${label} must be a non-empty path without NUL characters`);
  }
  return path.resolve(cwd, value);
}

function boundedWorktreePath(options, cwd, allowRoot = false) {
  const input = options.worktree_path ?? options.worktreePath ?? options.path ?? (allowRoot ? cwd : undefined);
  const target = safePath(input, cwd, 'worktree path');
  const relative = path.relative(cwd, target);
  if (path.isAbsolute(relative) || (!allowRoot && !relative) || input.split(/[\\/]/).includes('..')) {
    throw new Error('worktree path must stay in the bound workspace');
  }
  let current = cwd;
  for (const part of relative ? relative.split(path.sep) : []) {
    if (part.endsWith('.') || part.toLowerCase() === '.git' || part !== part.trim() || /[\p{Cc}:\\]/u.test(part)) {
      throw new Error('invalid worktree path component');
    }
    current = path.join(current, part);
    // Check existing ancestors even when the final worktree does not exist yet.
    if (lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw new Error('worktree path may not traverse a symlink or junction');
    }
  }
  return target;
}

function gitRef(value, label = 'git ref') {
  if (label === 'branch' && (typeof value !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.\/-]{0,254}$/.test(value)
      || value.includes('..') || value.split('/').some((part) => !part || part.startsWith('.') || part.endsWith('.') || part.endsWith('.lock')))) {
    throw new TypeError('invalid worktree branch');
  }
  if (typeof value !== 'string' || !value || value.startsWith('-') || /[\0\s]/.test(value)) {
    throw new TypeError(`${label} must be non-empty, without whitespace, and must not start with '-'`);
  }
  return value;
}

function execOptions(options) {
  return options.execFileSync ?? options.exec ?? execFileSync;
}

/** Run git without a shell. Returns stdout and throws a descriptive error on failure. */
export function runGit(args, options = {}) {
  if (!Array.isArray(args) || args.some((argument) => typeof argument !== 'string' || argument.includes('\0'))) {
    throw new TypeError('git arguments must be an array of strings without NUL characters');
  }
  object(options, 'git options');
  const cwd = safePath(options.cwd ?? process.cwd(), process.cwd(), 'git cwd');
  try {
    const output = execOptions(options)('git', args, {
      cwd,
      shell: false,
      windowsHide: true,
      encoding: 'utf8',
      timeout: options.timeoutMs ?? 30000,
      maxBuffer: options.maxBuffer ?? 16 * 1024 * 1024,
    });
    return Buffer.isBuffer(output) ? output.toString('utf8') : String(output ?? '');
  } catch (error) {
    const stderr = error?.stderr ? String(error.stderr).trim() : error?.message;
    const wrapped = new Error(`git ${args[0] ?? ''} failed: ${stderr || 'unknown error'}`, { cause: error });
    wrapped.code = error?.code;
    wrapped.status = error?.status;
    throw wrapped;
  }
}

export function parseWorktreeList(output) {
  if (typeof output !== 'string') throw new TypeError('worktree output must be a string');
  const records = [];
  let current = null;
  const flush = () => {
    if (current?.path) records.push(current);
    current = null;
  };
  const consume = (line) => {
    if (!line) { flush(); return; }
    const space = line.indexOf(' ');
    const key = space === -1 ? line : line.slice(0, space);
    const value = space === -1 ? '' : line.slice(space + 1);
    if (key === 'worktree') {
      flush();
      current = { path: path.resolve(value), head: null, branch: null, detached: false, bare: false,
        locked: false, prunable: false, reason: null };
      return;
    }
    if (!current) return;
    if (key === 'HEAD') current.head = value;
    else if (key === 'branch') current.branch = value;
    else if (key === 'detached' || key === 'bare' || key === 'locked' || key === 'prunable') {
      current[key] = true;
      if (value) current.reason = value;
    }
  };
  if (output.includes('\0')) output.split('\0').forEach(consume);
  else output.split(/\r?\n/).forEach(consume);
  flush();
  return records;
}

export function listWorktrees(options = {}) {
  if (typeof options === 'string') options = { cwd: options };
  return parseWorktreeList(runGit(['worktree', 'list', '--porcelain', '-z'], options));
}

export function createWorktree(options = {}) {
  object(options, 'create worktree options');
  const cwd = safePath(options.cwd ?? process.cwd(), process.cwd(), 'repository cwd');
  const worktreePath = boundedWorktreePath(options, cwd);
  const branch = options.branch === undefined ? null : gitRef(options.branch, 'branch');
  const base = gitRef(options.base ?? 'HEAD', 'base');
  const newBranch = options.newBranch === true;
  if (newBranch && !branch) throw new Error('newBranch requires a branch name');
  const args = ['worktree', 'add'];
  if (newBranch) args.push('-b', branch);
  if (options.detach === true || !branch) args.push('--detach');
  if (options.force === true) args.push('--force');
  args.push('--', worktreePath);
  if (branch && !newBranch) args.push(branch);
  else args.push(base);
  const output = runGit(args, { ...options, cwd });
  return { path: worktreePath, branch, base, detached: options.detach === true || !branch, output };
}

export function diffWorktree(options = {}) {
  if (typeof options === 'string') options = { worktreePath: options };
  object(options, 'diff worktree options');
  const cwd = safePath(options.cwd ?? process.cwd(), process.cwd(), 'repository cwd');
  const worktreePath = boundedWorktreePath(options, cwd, true);
  const base = gitRef(options.base ?? 'HEAD', 'diff base');
  const paths = stringList(options.paths, 'diff paths');
  return runGit(['diff', '--no-ext-diff', base, '--', ...paths], { ...options, cwd: worktreePath });
}

export function reviewWorktree(options = {}) {
  if (typeof options === 'string') options = { worktreePath: options };
  object(options, 'review worktree options');
  const cwd = safePath(options.cwd ?? process.cwd(), process.cwd(), 'repository cwd');
  const worktreePath = boundedWorktreePath(options, cwd, true);
  const base = gitRef(options.base ?? 'HEAD', 'review base');

  const worktreeHead = runGit(['rev-parse', 'HEAD'], { ...options, cwd: worktreePath }).trim();
  const destinationHead = runGit(['rev-parse', base], { ...options, cwd }).trim();

  const committed = runGit(['diff', '--no-ext-diff', destinationHead, worktreeHead], { ...options, cwd: worktreePath });
  const workingTree = runGit(['diff', '--no-ext-diff'], { ...options, cwd: worktreePath });

  const aheadLog = runGit(['log', '--oneline', `${destinationHead}..${worktreeHead}`], { ...options, cwd: worktreePath });
  const aheadCommits = aheadLog.trim() ? aheadLog.trim().split(/\r?\n/).filter(Boolean).length : 0;

  const committedDiffSha256 = createHash('sha256').update(committed).digest('hex');

  return {
    committed,
    working_tree: workingTree,
    committed_diff_sha256: committedDiffSha256,
    destination_head: destinationHead,
    worktree_head: worktreeHead,
    ahead_commits: aheadCommits,
    can_integrate: aheadCommits > 0,
  };
}

function samePath(left, right) {
  const a = path.resolve(left);
  const b = path.resolve(right);
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

export function integrateWorktree(options = {}) {
  object(options, 'integrate worktree options');
  const cwd = safePath(options.cwd ?? process.cwd(), process.cwd(), 'repository cwd');
  const worktreePath = boundedWorktreePath(options, cwd);
  const branch = options.branch === undefined ? null : gitRef(options.branch, 'branch');
  const entry = listWorktrees({ ...options, cwd }).find((item) => samePath(item.path, worktreePath));
  if (!entry) throw new Error(`path is not a registered worktree: ${worktreePath}`);
  if (branch && entry.branch !== `refs/heads/${branch}`) throw new Error('registered worktree branch does not match');
  if (!entry.head || !/^[0-9a-fA-F]{40,64}$/.test(entry.head)) {
    throw new Error('worktree does not have a valid commit head');
  }

  if (options.expectedHeadSha !== undefined) {
    if (typeof options.expectedHeadSha !== 'string' || !/^[0-9a-fA-F]{40,64}$/.test(options.expectedHeadSha)) {
      throw new TypeError('expectedHeadSha must be a 40-64 character hex SHA');
    }
    if (entry.head !== options.expectedHeadSha) {
      const error = new Error('worktree head has changed since review; re-review before integrating');
      error.code = 'conflict_required';
      throw error;
    }
  }

  if (options.expectedDiffSha256 !== undefined) {
    if (typeof options.expectedDiffSha256 !== 'string' || options.expectedDiffSha256.length !== 64) {
      throw new TypeError('expectedDiffSha256 must be a 64-character hex digest');
    }
    const destinationHead = runGit(['rev-parse', 'HEAD'], { ...options, cwd }).trim();
    const committed = runGit(['diff', '--no-ext-diff', destinationHead, entry.head], { ...options, cwd: worktreePath });
    const actualSha = createHash('sha256').update(committed).digest('hex');
    if (actualSha !== options.expectedDiffSha256) {
      const error = new Error('committed diff has changed since review; re-review before integrating');
      error.code = 'conflict_required';
      throw error;
    }
  }

  if (options.expectedDestinationHead !== undefined) {
    if (typeof options.expectedDestinationHead !== 'string' || !/^[0-9a-fA-F]{40,64}$/.test(options.expectedDestinationHead)) {
      throw new TypeError('expectedDestinationHead must be a 40-64 character hex SHA');
    }
    const destinationHead = runGit(['rev-parse', 'HEAD'], { ...options, cwd }).trim();
    if (destinationHead !== options.expectedDestinationHead) {
      const error = new Error('destination HEAD has changed since review; re-review before integrating');
      error.code = 'conflict_required';
      throw error;
    }
  }

  const status = runGit(['status', '--porcelain'], { ...options, cwd });
  if (status.trim() && options.allowDirty !== true) {
    throw new Error('destination worktree is dirty; commit or stash changes before integration');
  }
  const strategy = options.strategy ?? 'merge';
  if (!['merge', 'ff-only'].includes(strategy)) throw new Error("strategy must be 'merge' or 'ff-only'");
  const args = ['merge', strategy === 'ff-only' ? '--ff-only' : '--no-ff', '--no-edit'];
  if (options.message !== undefined) args.push('-m', text(options.message, '', 'merge message'));
  args.push('--', entry.head);
  const output = runGit(args, { ...options, cwd });
  let removed = false;
  if (options.remove === true) {
    const removeArgs = ['worktree', 'remove'];
    if (options.forceRemove === true) removeArgs.push('--force');
    removeArgs.push('--', worktreePath);
    runGit(removeArgs, { ...options, cwd });
    removed = true;
  }
  return { integrated: true, worktreePath, branch: entry.branch, commit: entry.head, strategy, output, removed };
}

function capsuleTarget(options) {
  const target = options.target ?? (options.peerId || options.peer ? 'peer' : 'engine');
  const action = options.action ?? 'continue';
  if (!['continue', 'fork'].includes(action)) throw new Error("capsule action must be 'continue' or 'fork'");
  if (!['engine', 'peer'].includes(target)) throw new Error("capsule target must be 'engine' or 'peer'");
  const destination = target === 'engine'
    ? { engine: text(options.engine ?? options.destinationEngine, '', 'destination engine') }
    : { peerId: text(options.peerId ?? options.peer, '', 'destination peer') };
  if (!destination.engine && !destination.peerId) throw new Error(`a destination ${target} is required`);
  return { action, target, destination };
}

/** Build a serializable quota-exhaustion Continue/Fork handoff capsule. */
export function buildQuotaCapsule(options = {}) {
  object(options, 'quota capsule options');
  const { action, target, destination } = capsuleTarget(options);
  const source = clone(options.source ?? {
    engine: options.sourceEngine ?? null,
    peerId: options.sourcePeerId ?? null,
    agentId: options.agentId ?? null,
    sessionId: options.sessionId ?? null,
  });
  return {
    version: HARNESS_STATE_VERSION,
    kind: 'quota-exhaustion',
    action,
    target,
    createdAt: new Date().toISOString(),
    reason: text(options.reason, 'quota_exhausted', 'capsule reason'),
    source,
    destination,
    lineage: action === 'fork'
      ? { parentSessionId: source.sessionId ?? null, forkId: options.forkId ?? `fork-${randomUUID()}` }
      : { sessionId: source.sessionId ?? null },
    task: clone(options.task ?? null),
    state: clone(options.state ?? null),
    context: clone(options.context ?? {}),
    checkpoint: clone(options.checkpoint ?? null),
    quota: clone(options.quota ?? null),
    resumeToken: options.resumeToken ?? null,
    nextStep: text(options.nextStep, '', 'next step'),
  };
}

export const createQuotaCapsule = buildQuotaCapsule;
export const buildContinuationCapsule = buildQuotaCapsule;

export function continueOnEngine(options = {}) {
  return buildQuotaCapsule({ ...options, action: 'continue', target: 'engine' });
}
export function continueOnPeer(options = {}) {
  return buildQuotaCapsule({ ...options, action: 'continue', target: 'peer' });
}
export function forkOnEngine(options = {}) {
  return buildQuotaCapsule({ ...options, action: 'fork', target: 'engine' });
}
export function forkOnPeer(options = {}) {
  return buildQuotaCapsule({ ...options, action: 'fork', target: 'peer' });
}

function finiteNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 ? number : null;
}

function usageEntries(payload) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') return [];
  const root = payload.data && typeof payload.data === 'object' ? payload.data : payload;
  for (const key of ['quotas', 'usage', 'engines', 'providers']) {
    if (Array.isArray(root[key])) return root[key];
  }
  if (['used', 'remaining', 'limit', 'tokensUsed'].some((key) => hasOwn(root, key))) return [root];
  for (const key of ['quotas', 'usage', 'engines', 'providers']) {
    if (root[key] && typeof root[key] === 'object' && !Array.isArray(root[key])) {
      return Object.entries(root[key]).map(([engine, value]) => ({ engine, ...value }));
    }
  }
  return [];
}

export function aggregateQuotaUsage(payload = []) {
  const byEngine = usageEntries(payload).map((entry, index) => {
    const item = entry && typeof entry === 'object' ? entry : {};
    const used = finiteNumber(item.used ?? item.tokensUsed ?? item.consumed);
    const limit = finiteNumber(item.limit ?? item.tokensLimit ?? item.quota);
    const explicitRemaining = finiteNumber(item.remaining ?? item.tokensRemaining);
    const remaining = explicitRemaining ?? (used !== null && limit !== null ? Math.max(0, limit - used) : null);
    const exhausted = item.exhausted === true || item.status === 'exhausted'
      || (remaining !== null && remaining <= 0) || (used !== null && limit !== null && limit > 0 && used >= limit);
    return {
      engine: text(item.engine ?? item.provider ?? item.name, `source-${index + 1}`, 'usage engine'),
      used,
      limit,
      remaining,
      unit: text(item.unit, 'tokens', 'usage unit'),
      resetAt: item.resetAt ?? item.reset ?? null,
      exhausted,
    };
  });
  const total = byEngine.reduce((sum, item) => ({
    used: sum.used + (item.used ?? 0),
    limit: sum.limit + (item.limit ?? 0),
    remaining: sum.remaining + (item.remaining ?? 0),
  }), { used: 0, limit: 0, remaining: 0 });
  return {
    generatedAt: new Date().toISOString(),
    byEngine,
    total,
    exhausted: byEngine.filter((item) => item.exhausted).map((item) => item.engine),
    hasUsage: byEngine.length > 0,
  };
}

export const aggregateUsage = aggregateQuotaUsage;

function offlineUsage(error, url) {
  return {
    ...aggregateQuotaUsage([]),
    online: false,
    offline: true,
    failOpen: true,
    url,
    error: { name: error?.name ?? 'Error', message: error?.message ?? String(error) },
  };
}

/** Poll the local overview API. Network/HTTP/JSON errors intentionally fail open. */
export async function pollQuotaUsage(options = {}) {
  object(options, 'quota polling options');
  const url = options.url ?? DEFAULT_QUOTA_URL;
  const parsed = new URL(url);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('quota URL must use HTTP or HTTPS');
  const timeoutMs = Math.min(Math.max(Number(options.timeoutMs ?? DEFAULT_QUOTA_TIMEOUT_MS) || 0, 1), 5000);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') return offlineUsage(new Error('fetch is unavailable'), url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      headers: { accept: 'application/json' },
      signal: controller.signal,
      redirect: 'error',
    });
    if (!response.ok) throw new Error(`quota endpoint returned HTTP ${response.status}`);
    const payload = await response.json();
    return { ...aggregateQuotaUsage(payload), online: true, offline: false, failOpen: true, url };
  } catch (error) {
    return offlineUsage(error, url);
  } finally {
    clearTimeout(timer);
  }
}

export class QuotaAggregator {
  constructor(options = {}) {
    object(options, 'quota aggregator options');
    this.options = { ...options };
    this.intervalMs = Math.max(Number(options.intervalMs ?? 30000) || 30000, 100);
    this.latest = null;
    this._timer = null;
    this._loop = null;
    this._running = false;
  }

  async poll() {
    this.latest = await pollQuotaUsage(this.options);
    return this.latest;
  }

  start() {
    if (this._running) return this;
    this._running = true;
    const tick = async () => {
      if (!this._running) return;
      try {
        await this.poll();
      } catch (error) {
        this.latest = offlineUsage(error, this.options.url ?? DEFAULT_QUOTA_URL);
      }
      if (!this._running) return;
      this._timer = setTimeout(() => {
        this._loop = tick();
      }, this.intervalMs);
      this._timer.unref?.();
    };
    this._loop = tick();
    return this;
  }

  async stop() {
    this._running = false;
    if (this._timer) clearTimeout(this._timer);
    this._timer = null;
    if (this._loop) await this._loop;
    this._loop = null;
    return this.latest;
  }
}

const profile = (actions) => Object.freeze({ actions: Object.freeze(actions) });
export const PERMISSION_PROFILES = Object.freeze({
  auto: profile({ read: 'allow', write: 'allow', execute: 'allow', network: 'allow', hooks: 'allow' }),
  accept_edits: profile({ read: 'allow', write: 'allow', execute: 'prompt', network: 'prompt', hooks: 'allow' }),
  read_only: profile({ read: 'allow', write: 'deny', execute: 'deny', network: 'deny', hooks: 'deny' }),
  strict_lease: profile({ read: 'allow', write: 'lease', execute: 'lease', network: 'lease', hooks: 'lease' }),
});

export class HookPermissionManager {
  constructor(options = {}) {
    object(options, 'permission manager options');
    this.mode = 'auto';
    this._hooks = new Map();
    this._lease = null;
    this.setMode(options.mode ?? 'auto');
  }

  setMode(mode) {
    if (!PERMISSION_MODES.includes(mode)) throw new Error(`unknown permission mode: ${mode}`);
    this.mode = mode;
    return this;
  }

  getProfile() {
    return { mode: this.mode, ...PERMISSION_PROFILES[this.mode] };
  }

  _validLease(action, lease) {
    const candidate = lease ?? this._lease;
    if (!candidate) return false;
    if (typeof candidate === 'string') return candidate === this._lease?.token
      && Date.parse(this._lease.expiresAt) > Date.now()
      && (this._lease.actions.includes('*') || this._lease.actions.includes(action));
    return this._lease !== null
      && candidate.token === this._lease.token
      && Date.parse(candidate.expiresAt) > Date.now()
      && Array.isArray(candidate.actions)
      && (candidate.actions.includes('*') || candidate.actions.includes(action));
  }

  check(action, options = {}) {
    if (typeof action !== 'string' || !action) throw new TypeError('permission action is required');
    const normalized = ACTION_ALIASES[action] ?? action;
    let decision = PERMISSION_PROFILES[this.mode].actions[normalized] ?? 'deny';
    if (this.mode === 'read_only' && normalized === 'hooks' && options.readOnly === true) decision = 'allow';
    if (decision === 'lease' && this._validLease(normalized, options.lease)) decision = 'allow';
    return { allowed: decision === 'allow', decision, action: normalized, mode: this.mode };
  }

  can(action, options) {
    return this.check(action, options).allowed;
  }

  authorize(action, options) {
    const result = this.check(action, options);
    if (!result.allowed) {
      const error = new Error(`${result.action} is ${result.decision} in ${result.mode} mode`);
      error.code = result.decision === 'prompt' ? 'APPROVAL_REQUIRED'
        : result.decision === 'lease' ? 'LEASE_REQUIRED' : 'PERMISSION_DENIED';
      error.permission = result;
      throw error;
    }
    return result;
  }

  grantLease(options = {}) {
    const ttlMs = Number(options.ttlMs ?? 5 * 60 * 1000);
    if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > 24 * 60 * 60 * 1000) {
      throw new Error('lease ttlMs must be positive and no more than 24 hours');
    }
    this._lease = {
      token: randomUUID(),
      owner: text(options.owner, 'local', 'lease owner'),
      actions: stringList(options.actions ?? ['write', 'execute', 'network', 'hooks'], 'lease actions'),
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + ttlMs).toISOString(),
    };
    return clone(this._lease);
  }

  revokeLease() {
    const hadLease = this._lease !== null;
    this._lease = null;
    return hadLease;
  }

  registerHook(event, handler, options = {}) {
    event = text(event, '', 'hook event');
    if (!event || typeof handler !== 'function') throw new TypeError('hook event and function handler are required');
    const hook = {
      id: id(options.id, 'hook'),
      event,
      handler,
      readOnly: options.readOnly === true,
    };
    const hooks = this._hooks.get(event) ?? [];
    if (hooks.some((item) => item.id === hook.id)) throw new Error(`duplicate hook id: ${hook.id}`);
    hooks.push(hook);
    this._hooks.set(event, hooks);
    return hook.id;
  }

  removeHook(event, hookId) {
    const hooks = this._hooks.get(event) ?? [];
    const remaining = hooks.filter((hook) => hook.id !== hookId);
    if (remaining.length) this._hooks.set(event, remaining);
    else this._hooks.delete(event);
    return remaining.length !== hooks.length;
  }

  listHooks(event) {
    const hooks = event === undefined ? [...this._hooks.values()].flat() : this._hooks.get(event) ?? [];
    return hooks.map(({ id: hookId, event: hookEvent, readOnly }) => ({ id: hookId, event: hookEvent, readOnly }));
  }

  async runHooks(event, payload, options = {}) {
    const results = [];
    for (const hook of [...(this._hooks.get(event) ?? [])]) {
      const permission = this.check('hooks', { lease: options.lease, readOnly: hook.readOnly });
      if (!permission.allowed) {
        results.push({ id: hook.id, status: 'skipped', permission });
        continue;
      }
      try {
        const value = await hook.handler(clone(payload), { event, mode: this.mode, hookId: hook.id });
        results.push({ id: hook.id, status: 'fulfilled', value });
      } catch (error) {
        if (options.throwOnError === true) throw error;
        results.push({ id: hook.id, status: 'rejected', error });
      }
    }
    return results;
  }
}

export const PermissionManager = HookPermissionManager;
export function createPermissionManager(options) {
  return new HookPermissionManager(options);
}

export const CLI_HELP = `harness-manager.mjs — clean-room orchestration helpers

Usage:
  node plugin/scripts/harness-manager.mjs --help

The module is primarily an importable API. It does not mutate repositories,
start polling, or execute hooks when imported or when printing this help.

Permission modes: ${PERMISSION_MODES.join(', ')}
Default quota endpoint: ${DEFAULT_QUOTA_URL}
`;

export function runCli(argv = process.argv.slice(2)) {
  if (!Array.isArray(argv)) throw new TypeError('CLI arguments must be an array');
  if (argv.length === 0 || argv.every((argument) => argument === '--help' || argument === '-h')) return CLI_HELP;
  throw new Error(`unknown argument: ${String(argv.find((argument) => argument !== '--help' && argument !== '-h'))}`);
}

const isMain = process.argv[1] && samePath(fileURLToPath(import.meta.url), process.argv[1]);
if (isMain) {
  try {
    process.stdout.write(runCli());
  } catch (error) {
    process.stderr.write(`${error.message}\n\n${CLI_HELP}`);
    process.exitCode = 2;
  }
}
