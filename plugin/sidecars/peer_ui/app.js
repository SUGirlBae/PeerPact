// PeerPact aux-pane sidecar frontend.
// Uses `window.sidecar.fetch` for all actions (including x-sidecar-token),
// host theme tokens synced by preload.js, and strict textContent DOM rendering.

(() => {
  const POLL_MS = 2000;

  function canPauseTask(task) {
    const st = String(task?.state || '').trim();
    return st === 'accepted' || st === 'active';
  }

  function canResumeTask(task) {
    return String(task?.state || '').trim() === 'blocked';
  }

  function parseTaskDeps(task) {
    if (Array.isArray(task?.depends_on)) {
      return task.depends_on.map((d) => String(d || '').trim()).filter(Boolean);
    }
    if (typeof task?.contract_json === 'string' && task.contract_json.trim()) {
      try {
        const parsed = JSON.parse(task.contract_json);
        if (Array.isArray(parsed?.depends_on)) {
          return parsed.depends_on.map((d) => String(d || '').trim()).filter(Boolean);
        }
      } catch {
        // Ignore malformed contract JSON in UI rendering.
      }
    }
    return [];
  }

  function parseTaskPaths(task) {
    if (Array.isArray(task?.owned_paths)) {
      return task.owned_paths.map((p) => String(p || '').trim()).filter(Boolean);
    }
    if (typeof task?.contract_json === 'string' && task.contract_json.trim()) {
      try {
        const parsed = JSON.parse(task.contract_json);
        if (Array.isArray(parsed?.owned_paths)) {
          return parsed.owned_paths.map((p) => String(p || '').trim()).filter(Boolean);
        }
      } catch {
        // Ignore malformed contract JSON in UI rendering.
      }
    }
    return [];
  }

  function orderNodesByDag(items) {
    const list = Array.isArray(items) ? items : [];
    const byKey = new Map();
    for (const item of list) {
      if (item?.task_id) byKey.set(String(item.task_id), item);
      if (item?.title) byKey.set(String(item.title), item);
    }
    const visited = new Set();
    const visiting = new Set();
    const ordered = [];

    function visit(item, depth) {
      const id = String(item?.task_id || item?.title || '');
      if (!id || visited.has(id) || visiting.has(id)) return;
      visiting.add(id);
      const deps = parseTaskDeps(item);
      for (const dep of deps) {
        const target = byKey.get(dep);
        if (target) visit(target, depth + 1);
      }
      visiting.delete(id);
      visited.add(id);
      ordered.push({ item, deps });
    }

    for (const item of list) visit(item, 0);
    return ordered;
  }

  function extractTextFromBodyField(raw) {
    if (typeof raw === 'string') {
      if (!raw.trim()) return '';
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          const picked = parsed.text ?? parsed.title ?? parsed.question;
          if (typeof picked === 'string') return picked;
        }
      } catch {
        return raw;
      }
      return raw;
    }
    if (raw && typeof raw === 'object') {
      const picked = raw.text ?? raw.title ?? raw.question;
      if (typeof picked === 'string') return picked;
    }
    return '';
  }

  function extractBoardText(msg) {
    if (typeof msg?.text === 'string') return msg.text;
    const fromBodyJson = extractTextFromBodyField(msg?.body_json);
    if (fromBodyJson !== '') return fromBodyJson;
    const fromBody = extractTextFromBodyField(msg?.body);
    if (fromBody !== '') return fromBody;
    return '';
  }

  function unwrapDeck(payload) {
    if (!payload || typeof payload !== 'object') return null;
    if (payload.data && typeof payload.data === 'object') return payload.data;
    return payload;
  }

  // ---- Member tags (F14) -------------------------------------------------

  // Mirrors the node contract: lowercase, <= 32 chars, namespace colons allowed.
  const TAG_PATTERN = /^[a-z0-9][a-z0-9_:-]{0,31}$/;
  const MAX_MEMBER_TAGS = 16;

  function normalizeTag(raw) {
    const tag = String(raw ?? '').trim().replace(/^#/, '').toLowerCase();
    return TAG_PATTERN.test(tag) ? tag : '';
  }

  function parseTagInput(text) {
    const tags = [];
    const invalid = [];
    for (const part of String(text ?? '').split(/[\s,;]+/)) {
      const raw = part.trim();
      if (!raw) continue;
      const tag = normalizeTag(raw);
      if (!tag) invalid.push(raw);
      else if (!tags.includes(tag)) tags.push(tag);
    }
    return { tags, invalid };
  }

  function cleanTagList(list) {
    return (Array.isArray(list) ? list : []).map((t) => String(t ?? '').trim()).filter(Boolean);
  }

  /**
   * Normalize a deck local_node / peer row into one member view model.
   * Editable tags are the authoritative self tags for the local node and the
   * local coordinator annotations for a paired peer.
   */
  function normalizeMember(source, isSelf, fallbackFp = '') {
    const s = source && typeof source === 'object' ? source : {};
    const fingerprint = String(s.fingerprint || fallbackFp || '');
    const tags = cleanTagList(s.tags);
    const selfTags = isSelf ? tags : cleanTagList(s.self_tags);
    const localTags = isSelf ? [] : cleanTagList(s.local_tags);
    return {
      is_self: Boolean(isSelf),
      fingerprint,
      display_name: String(s.display_name || '') || fingerprint || 'node',
      project_id: s.project_id ? String(s.project_id) : '',
      github_username: s.github_username ? String(s.github_username) : '',
      os_arch: s.os_arch ? String(s.os_arch) : '',
      role: s.role ? String(s.role) : '',
      trust_state: isSelf ? 'self' : String(s.trust_state || ''),
      activity_state: String(s.activity_state || (s.online ? 'online' : (isSelf ? 'waiting' : 'offline'))),
      transport_path: s.transport_path ? String(s.transport_path) : '',
      transport_state: s.transport_state ? String(s.transport_state) : '',
      endpoint: s.endpoint ? String(s.endpoint) : '',
      channels: cleanTagList(s.channels),
      last_seen_at: s.last_seen_at ?? null,
      outbox_pending: Number(s.outbox_pending) || 0,
      active_tasks_count: Number(s.active_tasks_count) || 0,
      active_leases_count: Number(s.active_leases_count) || 0,
      listening: s.listening === true,
      workspace_root: s.workspace_root ? String(s.workspace_root) : '',
      stalled: s.stalled === true,
      tags,
      self_tags: selfTags,
      local_tags: localTags,
      editable_tags: isSelf ? selfTags : localTags,
    };
  }

  function baseName(path) {
    const parts = String(path || '').split(/[\\/]+/).filter(Boolean);
    return parts.length > 0 ? parts[parts.length - 1] : '';
  }

  function formatAgo(ms, now = Date.now()) {
    const ts = Number(ms);
    if (!Number.isFinite(ts) || ts <= 0) return 'never';
    const sec = Math.floor(Math.max(0, now - ts) / 1000);
    if (sec < 10) return 'just now';
    if (sec < 60) return `${sec}s ago`;
    const min = Math.floor(sec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.floor(min / 60);
    if (hr < 48) return `${hr}h ago`;
    return `${Math.floor(hr / 24)}d ago`;
  }

  /**
   * Structured (non-editable) member pills: host, role/trust, channel, activity,
   * last seen, outbox, and work counters. Custom tags are rendered separately.
   */
  function memberPills(member, now = Date.now()) {
    const pills = [];
    const push = (kind, text, title) => {
      if (text) pills.push({ kind, text, title: title || kind });
    };
    push('host', member.is_self ? 'local' : 'remote', 'Machine location');
    push('host', member.os_arch, 'OS / architecture');
    push('host', member.github_username ? `@${member.github_username}` : '', 'GitHub username');
    push('role', member.role, 'Role');
    push('trust', member.trust_state, 'Trust state');
    push('activity', member.activity_state, 'Activity');
    if (member.stalled) push('activity', 'stalled', 'Assigned work is idle');
    push('transport', member.transport_path || member.transport_state, 'Transport path');
    push('transport', member.endpoint, 'Direct endpoint');
    if (member.is_self) {
      push('transport', member.listening ? 'listening' : '', 'Peer listener bound');
      push('host', baseName(member.workspace_root) ? `ws:${baseName(member.workspace_root)}` : '', 'Bound workspace');
    } else {
      push('seen', `last seen ${formatAgo(member.last_seen_at, now)}`, 'Last seen');
    }
    for (const ch of member.channels) push('channel', `#${ch}`, 'Channel');
    if (member.outbox_pending > 0) push('outbox', `outbox: ${member.outbox_pending} queued`, 'Unacked frames');
    if (member.active_tasks_count > 0) {
      push('work', `${member.active_tasks_count} task${member.active_tasks_count === 1 ? '' : 's'}`, 'Active tasks');
    }
    if (member.active_leases_count > 0) {
      push('work', `${member.active_leases_count} lease${member.active_leases_count === 1 ? '' : 's'}`, 'Held file leases');
    }
    return pills;
  }

  /**
   * Validate a tag edit and build the `POST /api/actions/member-tags` payload.
   * `mode`: 'add' | 'set' | 'remove'.
   */
  function planTagEdit({ mode, member, input, projectId }) {
    const editable = member.editable_tags || [];
    const payload = {};
    const pid = String(projectId || member.project_id || '').trim();
    if (pid) payload.project_id = pid;
    if (!member.is_self && member.fingerprint) payload.fingerprint = member.fingerprint;

    if (mode === 'remove') {
      const tag = normalizeTag(input);
      if (!tag) return { ok: false, error: `Invalid tag: ${String(input ?? '')}` };
      payload.remove = [tag];
      return { ok: true, payload };
    }

    const parsed = parseTagInput(input);
    if (parsed.invalid.length > 0) {
      return {
        ok: false,
        error: `Invalid tag(s): ${parsed.invalid.join(', ')} (use a-z 0-9 _ : -, max 32 chars)`,
      };
    }
    if (mode === 'add') {
      if (parsed.tags.length === 0) return { ok: false, error: 'Enter at least one tag to add' };
      const union = new Set([...editable, ...parsed.tags]);
      if (union.size > MAX_MEMBER_TAGS) {
        return { ok: false, error: `At most ${MAX_MEMBER_TAGS} tags per member` };
      }
      payload.add = parsed.tags;
      return { ok: true, payload };
    }
    if (mode === 'set') {
      if (parsed.tags.length > MAX_MEMBER_TAGS) {
        return { ok: false, error: `At most ${MAX_MEMBER_TAGS} tags per member` };
      }
      payload.tags = parsed.tags;
      return { ok: true, payload };
    }
    return { ok: false, error: `Unknown tag edit mode: ${String(mode)}` };
  }

  const SEQ_CITATION_RE = /(^|[^\p{L}\p{N}_&#/-])#([1-9]\d{0,8})(?![\p{L}\p{N}_-])/gu;

  function extractSeqCitations(text) {
    const seen = new Set();
    if (typeof text !== 'string') return [];
    for (const match of text.matchAll(new RegExp(SEQ_CITATION_RE.source, 'gu'))) seen.add(Number(match[2]));
    return [...seen];
  }

  function parseBodyObject(value) {
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
    if (typeof value !== 'string') return null;
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null; // External display metadata may be malformed; never execute it.
    }
  }

  function classifyBoardMarkers(msg) {
    const body = parseBodyObject(msg?.body_json) || parseBodyObject(msg?.body) || {};
    const kinds = new Set();
    const markers = Array.isArray(msg?.markers) ? msg.markers : (Array.isArray(body.markers) ? body.markers : []);
    for (const marker of markers) {
      const kind = String(marker?.kind || marker || '').toLowerCase();
      if (['checkpoint', 'done', 'stall'].includes(kind)) kinds.add(kind);
    }
    for (const line of String(typeof msg === 'string' ? msg : extractBoardText(msg)).split(/\r?\n/)) {
      const text = line.trimStart().replace(/^(?:\[swarm:[^\]]*\]\s*)+/, '');
      const match = /^\[(checkpoint|done|stall)\]/i.exec(text);
      if (match) kinds.add(match[1].toLowerCase());
    }
    return { checkpoint: kinds.has('checkpoint'), done: kinds.has('done'), stall: kinds.has('stall') };
  }

  function extractTaskGateInfo(task) {
    const contract = parseBodyObject(task?.contract_json) || parseBodyObject(task?.contract) || {};
    const rawReclaim = parseBodyObject(task?.reclaim) || parseBodyObject(contract.reclaim);
    const findings = Array.isArray(task?.findings) ? task.findings : (Array.isArray(contract.findings) ? contract.findings : []);
    return {
      role: String(task?.role ?? contract.role ?? '').trim(),
      group: String(task?.group ?? contract.group ?? '').trim(),
      gateVerdict: String(task?.gate_verdict ?? contract.gate_verdict ?? '').trim(),
      verifierEvidence: String(task?.verifier_evidence ?? contract.verifier_evidence ?? task?.evidence ?? contract.evidence ?? '').trim(),
      findings: findings.filter((value) => value !== null && value !== undefined && String(value).trim()),
      declineReason: String(task?.decline_reason ?? contract.decline_reason ?? '').trim(),
      reclaim: rawReclaim ? {
        pass: Number.isFinite(Number(rawReclaim.pass)) ? Number(rawReclaim.pass) : 0,
        reason: String(rawReclaim.reason || ''),
        deadOwnerFp: String(rawReclaim.dead_owner_fp ?? rawReclaim.deadOwnerFp ?? ''),
      } : null,
    };
  }

  const ATTENTION_KIND_RANK = new Map(['decision', 'failure', 'review', 'stuck', 'quota', 'error', 'fyi'].map((kind, index) => [kind, index]));
  const ATTENTION_SEV_RANK = new Map([['high', 0], ['med', 1], ['low', 2]]);

  function extractWorkflowOverview(deck) {
    const workflows = Array.isArray(deck?.workflows) ? deck.workflows.filter(Boolean) : [];
    const tasks = Array.isArray(deck?.tasks) ? deck.tasks.filter(Boolean) : [];
    const taskList = tasks.length ? tasks : workflows.flatMap((wf) => Array.isArray(wf.subtasks) ? wf.subtasks.filter(Boolean) : []);
    const messages = Array.isArray(deck?.board_messages) ? deck.board_messages.filter(Boolean) : [];
    // Deck rows are key-ordered, not chronological. Select explicitly without mutating the snapshot.
    const createdAt = (workflow) => Number.isFinite(Number(workflow?.created_at)) ? Number(workflow.created_at) : 0;
    const latest = workflows.reduce((selected, workflow) => {
      if (!selected) return workflow;
      const delta = createdAt(workflow) - createdAt(selected);
      return delta > 0 || (delta === 0 && String(workflow.workflow_id || '') > String(selected.workflow_id || '')) ? workflow : selected;
    }, null);
    const deckOv = parseBodyObject(deck?.overview);
    const wfOv = parseBodyObject(latest?.overview);
    const countMap = Object.create(null);
    for (const kind of ['proposed', 'accepted', 'active', 'blocked', 'submitted', 'verified', 'rejected', 'cancelled']) countMap[kind] = 0;
    for (const task of taskList) {
      const state = String(task.state || '').trim().toLowerCase();
      if (state) countMap[state] = (Object.hasOwn(countMap, state) ? countMap[state] : 0) + 1;
    }
    for (const [key, value] of Object.entries(deckOv?.counts || wfOv?.counts || {})) {
      if (Number.isFinite(Number(value)) && Number(value) >= 0) countMap[key] = Number(value);
    }
    const numberOr = (value, fallback) => value !== null && value !== undefined && Number.isFinite(Number(value)) ? Math.max(0, Number(value)) : fallback;
    const progress_total = numberOr(deckOv?.progress_total, numberOr(wfOv?.progress_total, taskList.length));
    const progress_done = numberOr(deckOv?.progress_done, numberOr(wfOv?.progress_done, countMap.verified));
    const markers = { checkpoint: 0, done: 0, stall: 0 };
    for (const message of messages) {
      const found = classifyBoardMarkers(message);
      for (const key of Object.keys(markers)) if (found[key]) markers[key] += 1;
    }
    for (const key of Object.keys(markers)) {
      const wfCount = workflows.reduce((sum, wf) => sum + (Array.isArray(wf[`${key}_markers`]) ? wf[`${key}_markers`].length : 0), 0);
      markers[key] = numberOr(deckOv?.markers?.[key], Math.max(markers[key], wfCount));
    }
    const risks = new Map();
    const pushRisk = (raw) => {
      if (!raw || typeof raw !== 'object') return;
      const risk = {
        task_id: raw.task_id ? String(raw.task_id) : null,
        boost_id: raw.boost_id ? String(raw.boost_id) : null,
        title: String(raw.title || raw.task_id || raw.boost_id || 'Residual risk'),
        reason: String(raw.reason || ''),
        pass: raw.pass !== null && raw.pass !== undefined && Number.isFinite(Number(raw.pass)) ? Number(raw.pass) : null,
        dead_owner_fp: raw.dead_owner_fp ? String(raw.dead_owner_fp) : null,
        ref_seq: Number.isInteger(Number(raw.ref_seq)) && Number(raw.ref_seq) > 0 ? Number(raw.ref_seq) : null,
      };
      const key = JSON.stringify([risk.task_id, risk.boost_id, risk.title, risk.reason]);
      if (!risks.has(key)) risks.set(key, risk);
    };
    for (const raw of Array.isArray(deckOv?.residual_risks) ? deckOv.residual_risks : []) pushRisk(raw);
    for (const wf of workflows) {
      for (const raw of Array.isArray(wf.residual_risks) ? wf.residual_risks : []) pushRisk(raw);
      for (const raw of Array.isArray(wf.overview?.residual_risks) ? wf.overview.residual_risks : []) pushRisk(raw);
      if (wf.boost?.state === 'budget_exhausted') pushRisk({ boost_id: wf.boost.boost_id || wf.workflow_id, title: wf.goal_title || 'Boost budget exhausted', reason: wf.boost.conclusion || 'budget_exhausted' });
    }
    for (const task of taskList) {
      const gate = extractTaskGateInfo(task);
      if (gate.reclaim?.pass >= 3) pushRisk({ task_id: task.task_id, title: task.title || task.task_id, reason: gate.reclaim.reason || 'circuit_breaker_tripped', pass: gate.reclaim.pass, dead_owner_fp: gate.reclaim.deadOwnerFp });
    }
    const residual_risks = [...risks.values()];
    const circuit_breaker_tripped = Boolean(deckOv?.circuit_breaker_tripped) || workflows.some((wf) => wf.overview?.circuit_breaker_tripped) || residual_risks.some((risk) => risk.pass >= 3);
    const explicitPhase = parseBodyObject(deckOv?.phase) || parseBodyObject(wfOv?.phase);
    const phase = explicitPhase?.label ? { label: String(explicitPhase.label), index: numberOr(explicitPhase.index, 1), total: numberOr(explicitPhase.total, 4) }
      : circuit_breaker_tripped ? { label: 'Tripped', index: 4, total: 4 }
        : progress_total > 0 && progress_done >= progress_total ? { label: 'Completed', index: 4, total: 4 }
          : countMap.submitted || countMap.rejected ? { label: 'Verification / Review', index: 3, total: 4 }
            : countMap.accepted || countMap.active || countMap.blocked || workflows.some((wf) => wf.state === 'active') ? { label: 'In Progress', index: 2, total: 4 }
              : { label: 'Queued', index: 1, total: 4 };
    const rawAttention = [...(Array.isArray(deckOv?.attention) ? deckOv.attention : [])];
    for (const wf of workflows) if (Array.isArray(wf.overview?.attention)) rawAttention.push(...wf.overview.attention);
    if (!rawAttention.length) {
      for (const task of taskList) {
        const gate = extractTaskGateInfo(task);
        const state = String(task.state || '');
        if (['blocked', 'rejected', 'declined', 'submitted'].includes(state)) rawAttention.push({ id: `task-${task.task_id}`, kind: state === 'submitted' ? 'review' : 'failure', severity: 'high', title: `${task.title || task.task_id} (${state})`, detail: gate.declineReason || gate.verifierEvidence || gate.findings.join('; ') });
      }
      for (const wf of workflows) if (wf.boost?.state === 'budget_exhausted') rawAttention.push({ id: `quota-${wf.workflow_id}`, kind: 'quota', severity: 'high', title: 'Boost budget exhausted', detail: wf.boost.conclusion || wf.goal_title });
      for (const message of messages) if (classifyBoardMarkers(message).stall) rawAttention.push({ id: `stall-${message.seq}`, kind: 'stuck', severity: 'med', title: `Stall reported${message.seq ? ` #${message.seq}` : ''}`, detail: extractBoardText(message).slice(0, 140), refs: [message.seq] });
    }
    const attentionMap = new Map();
    for (const raw of rawAttention) {
      if (!raw || typeof raw !== 'object') continue;
      const kind = String(raw.kind || 'fyi').toLowerCase();
      const id = String(raw.id || `${kind}:${raw.title || ''}`);
      if (!attentionMap.has(id)) attentionMap.set(id, { id, kind, severity: String(raw.severity || 'med').toLowerCase(), title: String(raw.title || id), detail: String(raw.detail || ''), task_id: raw.task_id || null, refs: Array.isArray(raw.refs) ? raw.refs : [] });
    }
    const attention = [...attentionMap.values()].sort((a, b) => ((ATTENTION_KIND_RANK.get(a.kind) ?? 99) - (ATTENTION_KIND_RANK.get(b.kind) ?? 99)) || ((ATTENTION_SEV_RANK.get(a.severity) ?? 99) - (ATTENTION_SEV_RANK.get(b.severity) ?? 99)));
    const headline = String(deckOv?.headline || wfOv?.headline || latest?.goal_title || (progress_total ? `${progress_done}/${progress_total} tasks verified · ${phase.label}` : 'No active workflow'));
    return { headline, phase, progress_done, progress_total, counts: countMap, markers, attention, residual_risks, circuit_breaker_tripped, mention_edges: Array.isArray(deckOv?.mention_edges) ? deckOv.mention_edges : [] };
  }

  const ALLOWED_AUTH_ROLES = new Set(['observer', 'collaborator', 'owner']);

  function normalizeAuthRole(role) {
    const clean = String(role || '').trim().toLowerCase();
    return ALLOWED_AUTH_ROLES.has(clean) ? clean : 'observer';
  }

  function parseChangelogMarkdown(markdown) {
    const text = String(markdown || '').trim();
    if (!text) return [];
    const releases = [];
    let currentRelease = null;
    let currentSection = null;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const relMatch = /^##\s+\[?([^\]\s]+)\]?(?:\s*[-–]\s*(.+))?$/.exec(line);
      if (relMatch) {
        currentRelease = { version: relMatch[1], date: (relMatch[2] || '').trim(), sections: [] };
        releases.push(currentRelease);
        currentSection = null;
        continue;
      }
      const secMatch = /^###\s+(.+)$/.exec(line);
      if (secMatch) {
        if (!currentRelease) {
          currentRelease = { version: 'Changelog', date: '', sections: [] };
          releases.push(currentRelease);
        }
        currentSection = { title: secMatch[1].trim(), items: [] };
        currentRelease.sections.push(currentSection);
        continue;
      }
      const itemMatch = /^[-*]\s+(.+)$/.exec(line);
      if (itemMatch) {
        if (!currentRelease) {
          currentRelease = { version: 'Changelog', date: '', sections: [] };
          releases.push(currentRelease);
        }
        if (!currentSection) {
          currentSection = { title: 'Changes', items: [] };
          currentRelease.sections.push(currentSection);
        }
        currentSection.items.push(itemMatch[1].trim());
      }
    }
    return releases;
  }

  const logicApi = {
    canPauseTask,
    canResumeTask,
    parseTaskDeps,
    parseTaskPaths,
    orderNodesByDag,
    extractBoardText,
    unwrapDeck,
    normalizeTag,
    parseTagInput,
    normalizeMember,
    memberPills,
    planTagEdit,
    formatAgo,
    extractSeqCitations,
    extractTaskGateInfo,
    extractWorkflowOverview,
    classifyBoardMarkers,
    normalizeAuthRole,
    parseChangelogMarkdown,
  };
  if (typeof globalThis !== 'undefined') {
    globalThis.__PEER_UI_LOGIC__ = logicApi;
  }

  if (typeof document === 'undefined' || typeof window === 'undefined') {
    return;
  }

  const $ = (id) => document.getElementById(id);
  const sidecarFetch = (url, init) => (
    window.sidecar?.fetch
      ? window.sidecar.fetch(url, init)
      : window.fetch(url, init)
  );

  const uiState = {
    tab: 'tasks',
    projectFilter: '',
    deck: null,
    graph: null,
    tunnel: null,
    tunnelProvider: 'cloudflare',
    tailscaleCheck: null,
    versionInfo: null,
    pollTimer: 0,
    inFlight: false,
    toastTimer: 0,
    tagDrafts: new Map(),
    membersSig: '',
    hive: null,
    settingsInFlight: false,
  };

  function syncScheme() {
    const probe = document.createElement('span');
    probe.style.cssText = 'position:absolute;visibility:hidden;color:var(--background, #f7f7f8)';
    document.documentElement.appendChild(probe);
    const c = getComputedStyle(probe).color;
    probe.remove();
    const nums = (c.match(/[\d.]+/g) || []).map(Number);
    if (nums.length < 3) return;
    const scale = c.startsWith('color(') ? 1 : 255;
    const [r, g, b] = nums.slice(0, 3).map((v) => v / scale);
    const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    const theme = lum < 0.5 ? 'dark' : 'light';
    if (document.documentElement.dataset.theme !== theme) {
      document.documentElement.dataset.theme = theme;
    }
  }
  syncScheme();
  new MutationObserver(() => syncScheme()).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['style'],
  });

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showToast(msg) {
    const toast = $('toast');
    if (!toast) return;
    toast.textContent = String(msg || '');
    toast.classList.remove('hidden');
    clearTimeout(uiState.toastTimer);
    uiState.toastTimer = setTimeout(() => {
      toast.classList.add('hidden');
    }, 3200);
  }

  function setErrorBanner(message) {
    const banner = $('error-banner');
    if (!banner) return;
    if (!message) {
      banner.textContent = '';
      banner.classList.add('hidden');
      return;
    }
    banner.textContent = String(message);
    banner.classList.remove('hidden');
  }

  function setLiveStatus(kind, label) {
    const live = $('live-status');
    const lbl = $('live-label');
    if (!live || !lbl) return;
    live.classList.toggle('stale', kind === 'stale');
    live.classList.toggle('error', kind === 'error');
    lbl.textContent = label;
  }

  async function apiGet(path) {
    const res = await sidecarFetch(path, { method: 'GET' });
    const body = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok && body?.ok !== false, body };
  }

  async function apiPost(path, payload) {
    const res = await sidecarFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload ?? {}),
    });
    const body = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok && body?.ok !== false, body };
  }

  function formatErrorReply(reply) {
    const err = reply?.body?.error;
    if (err && typeof err === 'object') {
      return [err.code, err.message].filter(Boolean).join(': ') || 'Request failed';
    }
    return reply?.body?.message || err || `HTTP ${reply?.status || 500}`;
  }

  function renderEmpty(container, text) {
    container.replaceChildren(el('div', 'empty-state', text));
  }

  function appendCitedText(container, value) {
    const text = String(value ?? '');
    const re = new RegExp(SEQ_CITATION_RE.source, 'gu');
    let offset = 0;
    for (const match of text.matchAll(re)) {
      const start = match.index + match[1].length;
      if (start > offset) container.appendChild(document.createTextNode(text.slice(offset, start)));
      const seq = Number(match[2]);
      const link = el('button', 'seq-link', `#${seq}`);
      link.type = 'button';
      link.title = `Show board message #${seq}`;
      link.addEventListener('click', () => {
        switchTab('board');
        const card = $(`board-msg-${seq}`);
        if (!card) { showToast(`Message #${seq} is outside the loaded board window`); return; }
        for (const previous of document.querySelectorAll('.citation-target')) previous.classList.remove('citation-target');
        card.classList.add('citation-target');
        card.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
        card.focus?.({ preventScroll: true });
      });
      container.appendChild(link);
      offset = start + match[2].length + 1;
    }
    if (offset < text.length) container.appendChild(document.createTextNode(text.slice(offset)));
    return container;
  }

  function renderTaskGate(card, task) {
    const gate = extractTaskGateInfo(task);
    const badges = el('div', 'card-meta gate-badges');
    for (const [label, value] of [['role', gate.role], ['group', gate.group], ['gate', gate.gateVerdict]]) {
      if (value) badges.appendChild(el('span', 'badge', `${label}:${value}`));
    }
    if (gate.reclaim) {
      const badge = el('span', `badge ${gate.reclaim.pass >= 3 ? 'error' : 'blocked'}`, `reclaim:${gate.reclaim.pass}`);
      badge.title = [gate.reclaim.reason, gate.reclaim.deadOwnerFp].filter(Boolean).join(' · ');
      badges.appendChild(badge);
    }
    if (badges.childNodes.length) card.appendChild(badges);
    if (gate.verifierEvidence) card.appendChild(appendCitedText(el('div', 'card-body gate-evidence'), `Evidence: ${gate.verifierEvidence}`));
    if (gate.declineReason) card.appendChild(appendCitedText(el('div', 'card-body'), `Declined: ${gate.declineReason}`));
    if (gate.findings.length) {
      const findings = el('ul', 'gate-findings');
      for (const finding of gate.findings) findings.appendChild(appendCitedText(el('li'), typeof finding === 'string' ? finding : JSON.stringify(finding)));
      card.appendChild(findings);
    }
  }

  function renderWorkflowOverview(deck) {
    const container = $('workflow-overview');
    if (!container) return;
    const overview = extractWorkflowOverview(deck);
    const panel = el('article', 'panel overview-panel');
    const head = el('div', 'card-head');
    head.appendChild(appendCitedText(el('h2', 'section-title'), overview.headline));
    head.appendChild(el('span', `badge ${overview.circuit_breaker_tripped ? 'error' : ''}`, `${overview.phase.index}/${overview.phase.total} · ${overview.phase.label}`));
    panel.appendChild(head);
    panel.appendChild(el('div', 'card-meta', `${overview.progress_done}/${overview.progress_total} tasks verified`));
    const progress = el('progress', 'workflow-progress');
    progress.max = Math.max(1, overview.progress_total);
    progress.value = Math.min(overview.progress_done, progress.max);
    progress.setAttribute('aria-label', 'Verified workflow tasks');
    panel.appendChild(progress);
    const counts = el('div', 'card-meta');
    for (const [state, count] of Object.entries(overview.counts)) if (count) counts.appendChild(el('span', 'badge', `${state}:${count}`));
    for (const [kind, count] of Object.entries(overview.markers)) counts.appendChild(el('span', 'badge mono', `${kind}:${count}`));
    panel.appendChild(counts);
    panel.appendChild(el('h3', 'section-title', 'Attention (ranked)'));
    const attention = el('div', 'stack');
    for (const item of overview.attention) {
      const card = el('div', `attention-item severity-${item.severity}`);
      card.appendChild(el('span', 'badge', `${item.kind} · ${item.severity}`));
      card.appendChild(appendCitedText(el('strong'), item.title));
      if (item.detail) card.appendChild(appendCitedText(el('div', 'card-body'), item.detail));
      for (const ref of item.refs) {
        const seq = typeof ref === 'object' && ref !== null ? ref.seq ?? ref.ref_seq : ref;
        if (Number.isInteger(Number(seq)) && Number(seq) > 0) card.appendChild(appendCitedText(el('span'), ` #${Number(seq)}`));
      }
      attention.appendChild(card);
    }
    if (!overview.attention.length) renderEmpty(attention, 'No attention items.');
    panel.appendChild(attention);
    panel.appendChild(el('h3', 'section-title', `Residual risks (${overview.residual_risks.length})`));
    if (overview.circuit_breaker_tripped) panel.appendChild(el('div', 'banner warning', 'Circuit breaker tripped: review residual risk before restarting.'));
    const ledger = el('div', 'stack residual-risk-ledger');
    for (const risk of overview.residual_risks) {
      const entry = el('div', 'risk-entry');
      entry.appendChild(appendCitedText(el('strong'), risk.title));
      entry.appendChild(appendCitedText(el('div', 'card-body'), [risk.reason, risk.pass === null ? '' : `pass:${risk.pass}`, risk.dead_owner_fp ? `owner:${risk.dead_owner_fp}` : '', risk.ref_seq ? `#${risk.ref_seq}` : ''].filter(Boolean).join(' · ')));
      ledger.appendChild(entry);
    }
    if (!overview.residual_risks.length) renderEmpty(ledger, 'No residual risks recorded.');
    panel.appendChild(ledger);
    container.replaceChildren(panel);
  }

  function renderTasks(deck) {
    const container = $('tasks-list');
    const tasks = Array.isArray(deck?.tasks) ? deck.tasks : [];
    $('count-tasks').textContent = String(tasks.length);
    if (tasks.length === 0) {
      renderEmpty(container, 'No tasks recorded.');
      return;
    }

    const stateById = new Map();
    for (const t of tasks) {
      if (t?.task_id) stateById.set(String(t.task_id), String(t.state || ''));
    }

    const frag = document.createDocumentFragment();
    for (const task of tasks) {
      const card = el('article', 'card');
      const head = el('div', 'card-head');
      head.appendChild(el('div', 'card-title', task.title || task.task_id || 'Untitled task'));
      const badge = el('span', `badge ${String(task.state || '')}`, task.state || 'unknown');
      head.appendChild(badge);
      card.appendChild(head);

      const meta = el('div', 'card-meta');
      if (task.task_id) meta.appendChild(el('span', 'mono', `id:${task.task_id}`));
      if (task.project_id) meta.appendChild(el('span', '', `project:${task.project_id}`));
      const assignee = task.assignee_fp || task.assigned_to;
      if (assignee) meta.appendChild(el('span', 'mono', `assignee:${assignee}`));
      card.appendChild(meta);

      const deps = parseTaskDeps(task);
      if (deps.length > 0) {
        const depRow = el('div', 'card-meta');
        depRow.appendChild(el('span', '', 'depends_on:'));
        for (const depId of deps) {
          const depState = stateById.get(depId);
          const label = depState ? `${depId} (${depState})` : depId;
          depRow.appendChild(el('span', `badge mono ${depState === 'verified' ? 'verified' : 'blocked'}`, label));
        }
        card.appendChild(depRow);
      }

      const paths = parseTaskPaths(task);
      if (paths.length > 0) {
        card.appendChild(el('div', 'card-body mono', `paths: ${paths.join(', ')}`));
      }

      renderTaskGate(card, task);
      const actions = el('div', 'card-actions');
      if (canPauseTask(task)) {
        const pauseBtn = el('button', 'ghost-btn sm', 'Pause');
        pauseBtn.type = 'button';
        pauseBtn.dataset.action = 'task-pause';
        pauseBtn.dataset.taskId = String(task.task_id || '');
        pauseBtn.addEventListener('click', async () => {
          pauseBtn.disabled = true;
          const res = await apiPost('/api/actions/task-pause', {
            task_id: task.task_id,
            project_id: task.project_id,
            current_state: task.state,
          });
          if (!res.ok) {
            showToast(`Pause failed: ${formatErrorReply(res)}`);
            pauseBtn.disabled = false;
            return;
          }
          showToast(`Task ${task.task_id} paused`);
          await refreshDeck();
        });
        actions.appendChild(pauseBtn);
      }
      if (canResumeTask(task)) {
        const resumeBtn = el('button', 'primary-btn sm', 'Resume');
        resumeBtn.type = 'button';
        resumeBtn.dataset.action = 'task-resume';
        resumeBtn.dataset.taskId = String(task.task_id || '');
        resumeBtn.addEventListener('click', async () => {
          resumeBtn.disabled = true;
          const res = await apiPost('/api/actions/task-resume', {
            task_id: task.task_id,
            project_id: task.project_id,
          });
          if (!res.ok) {
            showToast(`Resume failed: ${formatErrorReply(res)}`);
            resumeBtn.disabled = false;
            return;
          }
          showToast(`Task ${task.task_id} resumed`);
          await refreshDeck();
        });
        actions.appendChild(resumeBtn);
      }
      if (actions.childNodes.length > 0) {
        card.appendChild(actions);
      }
      frag.appendChild(card);
    }
    container.replaceChildren(frag);
  }

  function renderWorkflowsAndGoals(deck) {
    renderWorkflowOverview(deck);
    const wfContainer = $('workflows-list');
    const goalContainer = $('goals-list');
    const workflows = Array.isArray(deck?.workflows) ? deck.workflows : [];
    const goals = Array.isArray(deck?.goals) ? deck.goals : [];
    $('count-workflows').textContent = String(workflows.length);

    if (workflows.length === 0) {
      renderEmpty(wfContainer, 'No active or recorded workflows.');
    } else {
      const frag = document.createDocumentFragment();
      for (const wf of workflows) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', wf.goal_title || wf.workflow_id || 'Workflow'));
        head.appendChild(el('span', `badge ${String(wf.state || '')}`, `${wf.mode || 'workflow'} · ${wf.state || 'open'}`));
        card.appendChild(head);

        const meta = el('div', 'card-meta');
        if (wf.workflow_id) meta.appendChild(el('span', 'mono', wf.workflow_id));
        if (wf.project_id) meta.appendChild(el('span', '', `project:${wf.project_id}`));
        if (wf.channel) meta.appendChild(el('span', 'mono', `#${wf.channel}`));
        card.appendChild(meta);

        if (wf.overview?.phase) card.appendChild(el('div', 'card-meta', `Phase: ${wf.overview.phase.label || ''}`));
        if (wf.boost?.question) card.appendChild(appendCitedText(el('div', 'card-body'), wf.boost.question));
        if (wf.boost) {
          const boostText = `boost ${wf.boost.boost_id || ''}: round ${wf.boost.rounds_used ?? 0}/${wf.boost.max_rounds ?? 0} (${wf.boost.state || ''})`;
          card.appendChild(el('div', 'card-body', boostText));
        }

        const ordered = orderNodesByDag(wf.subtasks || []);
        if (ordered.length > 0) {
          const dag = el('div', 'dag-list');
          for (const { item, deps } of ordered) {
            const node = el('div', 'dag-node');
            const row = el('div', 'dag-row');
            row.appendChild(el('span', 'card-title', item.title || item.task_id || 'Subtask'));
            row.appendChild(el('span', `badge ${String(item.state || '')}`, item.state || 'proposed'));
            node.appendChild(row);
            if (deps.length > 0) {
              node.appendChild(el('div', 'dag-edges mono', `<- depends_on: ${deps.join(', ')}`));
            }
            if (item.assigned_to) {
              node.appendChild(el('div', 'dag-edges mono', `assignee: ${item.assigned_to}`));
            }
            renderTaskGate(node, item);
            dag.appendChild(node);
          }
          card.appendChild(dag);
        }
        frag.appendChild(card);
      }
      wfContainer.replaceChildren(frag);
    }

    if (goals.length === 0) {
      renderEmpty(goalContainer, 'No goals recorded.');
    } else {
      const frag = document.createDocumentFragment();
      for (const g of goals) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', g.title || g.goal_id || 'Goal'));
        head.appendChild(el('span', `badge ${String(g.state || '')}`, g.state || 'open'));
        card.appendChild(head);
        const meta = el('div', 'card-meta');
        if (g.goal_id) meta.appendChild(el('span', 'mono', g.goal_id));
        if (g.workflow_mode) meta.appendChild(el('span', '', g.workflow_mode));
        if (g.parent_goal_id) meta.appendChild(el('span', 'mono', `parent:${g.parent_goal_id}`));
        card.appendChild(meta);
        frag.appendChild(card);
      }
      goalContainer.replaceChildren(frag);
    }
  }

  function currentProjectId() {
    return uiState.projectFilter.trim() || String(uiState.deck?.project_id || '');
  }

  async function submitTagEdit(member, mode, input) {
    const plan = planTagEdit({
      mode,
      member,
      input,
      projectId: member.project_id || currentProjectId(),
    });
    if (!plan.ok) {
      showToast(plan.error);
      return false;
    }
    const res = await apiPost('/api/actions/member-tags', plan.payload);
    if (!res.ok) {
      showToast(`Tag update failed: ${formatErrorReply(res)}`);
      return false;
    }
    uiState.tagDrafts.delete(member.fingerprint);
    uiState.membersSig = '';
    const count = Array.isArray(res.body?.data?.tags) ? res.body.data.tags.length : null;
    showToast(count === null ? 'Member tags updated' : `Member tags updated (${count} total)`);
    await refreshDeck();
    return true;
  }

  function buildTagPill(tag, member, kind, removable) {
    const pillEl = el('span', `tag-pill kind-custom ${kind}`);
    pillEl.appendChild(el('span', 'tag-text', tag));
    pillEl.title = kind === 'local' ? 'Local coordinator tag' : 'Self-declared tag';
    if (removable) {
      const btn = el('button', 'tag-remove', '\u00d7');
      btn.type = 'button';
      btn.setAttribute('aria-label', `Remove tag ${tag}`);
      btn.title = `Remove tag ${tag}`;
      btn.dataset.action = 'remove-tag';
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        const ok = await submitTagEdit(member, 'remove', tag);
        if (!ok) btn.disabled = false;
      });
      pillEl.appendChild(btn);
    }
    return pillEl;
  }

  function buildTagEditor(member) {
    const form = el('form', 'tag-editor');
    form.setAttribute('data-fp', member.fingerprint);
    const input = el('input', 'input sm mono');
    input.type = 'text';
    input.name = 'member-tags';
    input.id = `tag-input-${member.fingerprint.replace(/[^a-zA-Z0-9_-]/g, '')}`;
    input.placeholder = member.is_self ? 'tags, e.g. team:core gpu' : 'annotate peer, e.g. worker:gpu';
    input.setAttribute('autocomplete', 'off');
    input.setAttribute('aria-label', `Edit member tags for ${member.display_name}`);
    input.value = uiState.tagDrafts.get(member.fingerprint) || '';
    input.addEventListener('input', () => {
      uiState.tagDrafts.set(member.fingerprint, input.value);
    });

    const addBtn = el('button', 'ghost-btn sm', 'Add tag');
    addBtn.type = 'submit';
    addBtn.dataset.action = 'add-tag';
    addBtn.title = 'Add the listed tags';

    const setBtn = el('button', 'ghost-btn sm', 'Set tags');
    setBtn.type = 'button';
    setBtn.dataset.action = 'set-tags';
    setBtn.title = 'Replace all editable tags with the listed tags';

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      addBtn.disabled = true;
      await submitTagEdit(member, 'add', input.value);
      addBtn.disabled = false;
    });
    setBtn.addEventListener('click', async () => {
      if (!input.value.trim()) {
        showToast('Enter the tags to set, or use \u00d7 on a tag to remove it');
        return;
      }
      setBtn.disabled = true;
      await submitTagEdit(member, 'set', input.value);
      setBtn.disabled = false;
    });

    form.appendChild(input);
    form.appendChild(addBtn);
    form.appendChild(setBtn);
    return form;
  }

  function buildMemberCard(member) {
    const card = el('article', `card member-card ${member.is_self ? 'local-card' : 'peer-card'}`);
    card.setAttribute('data-fp', member.fingerprint);

    const head = el('div', 'card-head');
    head.appendChild(el('div', 'card-title', member.display_name));
    head.appendChild(el('span', `badge ${member.activity_state}`, member.activity_state));
    card.appendChild(head);

    const meta = el('div', 'card-meta');
    if (member.fingerprint) meta.appendChild(el('span', 'mono', member.fingerprint));
    if (member.project_id) meta.appendChild(el('span', '', `project:${member.project_id}`));
    card.appendChild(meta);

    const pillRow = el('div', 'pill-row');
    for (const p of memberPills(member)) {
      const node = el('span', `tag-pill kind-${p.kind}`, p.text);
      node.title = p.title;
      pillRow.appendChild(node);
    }
    card.appendChild(pillRow);

    const tagRow = el('div', 'tag-row');
    tagRow.appendChild(el('span', 'field-label', 'Tags'));
    let shown = 0;
    if (member.is_self) {
      for (const tag of member.self_tags) {
        tagRow.appendChild(buildTagPill(tag, member, 'self', true));
        shown += 1;
      }
    } else {
      for (const tag of member.self_tags) {
        tagRow.appendChild(buildTagPill(tag, member, 'self', false));
        shown += 1;
      }
      for (const tag of member.local_tags) {
        if (member.self_tags.includes(tag)) continue;
        tagRow.appendChild(buildTagPill(tag, member, 'local', true));
        shown += 1;
      }
    }
    if (shown === 0) tagRow.appendChild(el('span', 'meta-text', 'no tags'));
    card.appendChild(tagRow);

    card.appendChild(buildTagEditor(member));
    return card;
  }

  function renderMembers(deck) {
    const localContainer = $('local-node-card');
    const peersContainer = $('peers-list');
    const peers = Array.isArray(deck?.peers) ? deck.peers : [];
    $('count-peers').textContent = String(peers.length);

    let local = null;
    if (deck?.local_node && typeof deck.local_node === 'object') {
      local = normalizeMember(deck.local_node, true, deck.device_fp);
    } else if (deck?.device_fp) {
      local = normalizeMember({ display_name: 'This machine' }, true, deck.device_fp);
    }
    const members = peers.map((p) => normalizeMember(p, false));

    // Keep the user's in-progress tag edit: skip a repaint while an input in
    // the Peers tab has focus, and skip identical repaints entirely.
    const panel = $('tab-peers');
    const focused = document.activeElement;
    if (panel && focused && focused.tagName === 'INPUT' && panel.contains(focused)) return;
    const sig = JSON.stringify([local, members, Math.floor(Date.now() / 30000)]);
    if (sig === uiState.membersSig) return;
    uiState.membersSig = sig;

    if (local) {
      localContainer.replaceChildren(buildMemberCard(local));
    } else {
      renderEmpty(localContainer, 'Local node identity unavailable.');
    }

    if (members.length === 0) {
      renderEmpty(peersContainer, 'No paired peers yet.');
    } else {
      const frag = document.createDocumentFragment();
      for (const member of members) frag.appendChild(buildMemberCard(member));
      peersContainer.replaceChildren(frag);
    }
  }

  function renderPeersAndLeases(deck) {
    const leasesContainer = $('leases-list');
    const leases = Array.isArray(deck?.leases) ? deck.leases : [];
    renderMembers(deck);

    if (leases.length === 0) {
      renderEmpty(leasesContainer, 'No active file leases.');
    } else {
      const frag = document.createDocumentFragment();
      for (const lease of leases) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title mono', lease.rel_path || 'unknown path'));
        head.appendChild(el('span', 'badge mono', lease.holder_fp || 'unknown'));
        card.appendChild(head);
        const meta = el('div', 'card-meta');
        if (lease.project_id) meta.appendChild(el('span', '', `project:${lease.project_id}`));
        if (Number.isFinite(lease.expires_at)) {
          meta.appendChild(el('span', '', `expires ${new Date(lease.expires_at).toLocaleTimeString()}`));
        }
        card.appendChild(meta);
        frag.appendChild(card);
      }
      leasesContainer.replaceChildren(frag);
    }
  }

  function renderBoardAndAudit(deck) {
    const boardContainer = $('board-list');
    const auditContainer = $('audit-list');
    const messages = Array.isArray(deck?.board_messages) ? deck.board_messages : [];
    const auditTail = Array.isArray(deck?.audit_tail) ? deck.audit_tail : [];
    $('count-board').textContent = String(messages.length);

    if (messages.length === 0) {
      renderEmpty(boardContainer, 'No board messages yet.');
    } else {
      const frag = document.createDocumentFragment();
      for (const msg of messages) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', msg.author_name || msg.author_fp || 'peer'));
        const tag = msg.channel_id || msg.channel || 'general';
        head.appendChild(el('span', 'badge mono', msg.seq ? `#${msg.seq} · ${tag}` : tag));
        const seq = Number(msg.seq);
        if (Number.isInteger(seq) && seq > 0) {
          card.id = `board-msg-${seq}`;
          card.setAttribute('tabindex', '-1');
        }
        card.appendChild(head);
        card.appendChild(appendCitedText(el('div', 'card-body'), extractBoardText(msg)));
        frag.appendChild(card);
      }
      boardContainer.replaceChildren(frag);
    }

    if (auditTail.length === 0) {
      renderEmpty(auditContainer, 'No audit entries.');
    } else {
      const frag = document.createDocumentFragment();
      for (const entry of auditTail) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title mono', `${entry.actor || 'node'}:${entry.action || 'event'}`));
        head.appendChild(el('span', `badge ${entry.result === 'ok' ? 'ok' : 'error'}`, entry.result || 'ok'));
        card.appendChild(head);
        if (entry.target || entry.detail) {
          card.appendChild(el('div', 'card-meta mono', [entry.target, entry.detail].filter(Boolean).join(' · ')));
        }
        frag.appendChild(card);
      }
      auditContainer.replaceChildren(frag);
    }
  }

  function renderDeck(deck, graphSnapshot = null) {
    uiState.deck = deck;
    $('device-fp').textContent = deck?.device_fp || '---';
    const transportEl = $('transport-state');
    transportEl.textContent = deck?.transport_state || 'unknown';
    transportEl.className = `badge ${deck?.transport_state === 'online' ? 'ok' : ''}`;

    const killed = Boolean(deck?.killed);
    $('kill-banner').classList.toggle('hidden', !killed);
    const killBtn = $('kill-switch-btn');
    killBtn.textContent = killed ? 'Release Kill-Switch' : 'Engage Kill-Switch';
    killBtn.setAttribute('aria-pressed', killed ? 'true' : 'false');
    killBtn.classList.toggle('engaged', killed);

    const pendingCount = Array.isArray(deck?.pending_events)
      ? deck.pending_events.length
      : Number(deck?.pending_events || 0);
    const droppedCount = Number(deck?.dropped_events || 0);
    $('events-summary').textContent = `${pendingCount} pending · ${droppedCount} dropped`;

    const autoHandoff = $('auto-handoff-toggle');
    if (autoHandoff && !uiState.settingsInFlight) {
      autoHandoff.checked = deck?.sync_settings?.auto_handoff_on_stop !== false;
    }
    renderTasks(deck);
    renderWorkflowsAndGoals(deck);
    renderPeersAndLeases(deck);
    renderBoardAndAudit(deck);
    syncNodeProfileInputs(deck);
    if (graphSnapshot?.tunnel || deck?.tunnel) {
      renderTunnelCard(graphSnapshot?.tunnel || deck?.tunnel);
    }
    renderGraphTab(deck, graphSnapshot);
  }

  function syncNodeProfileInputs(deck) {
    const local = deck?.local_node;
    if (!local || typeof local !== 'object') return;
    const modelEl = $('node-profile-model');
    const provEl = $('node-profile-provider');
    const adapEl = $('node-profile-adapter');
    const focused = document.activeElement;
    if (focused && (focused === modelEl || focused === provEl || focused === adapEl)) return;
    if (modelEl && typeof local.ai_model === 'string' && !modelEl.value) modelEl.value = local.ai_model;
    if (provEl && typeof local.ai_provider === 'string' && !provEl.value) provEl.value = local.ai_provider;
    if (adapEl && typeof local.adapter === 'string' && !adapEl.value) adapEl.value = local.adapter;
  }

  function renderGraphTab(deck, graphSnapshot) {
    const graph = graphSnapshot || deck?.graph;
    const nodeCount = Array.isArray(graph?.nodes)
      ? graph.nodes.length
      : (Array.isArray(deck?.peers) ? deck.peers.length + 1 : 0);
    $('count-graph').textContent = String(nodeCount);
    if (!uiState.hive) return;
    try {
      uiState.hive.update(deck, graphSnapshot);
    } catch (err) {
      console.error('[peer_ui] graph render failed:', err);
      showToast(`Graph render failed: ${err?.message || err}`);
    }
  }

  async function fetchGraphSnapshot() {
    try {
      const pid = uiState.projectFilter.trim();
      const query = `?limit=500${pid ? `&project_id=${encodeURIComponent(pid)}` : ''}`;
      const reply = await apiGet(`/api/graph${query}`);
      if (!reply.ok) return null;
      const graph = unwrapDeck(reply.body);
      return graph && Array.isArray(graph.nodes) ? graph : null;
    } catch {
      return null;
    }
  }

  async function refreshDeck() {
    if (uiState.inFlight) return;
    uiState.inFlight = true;
    try {
      const pid = uiState.projectFilter.trim();
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      const reply = await apiGet(`/api/state${query}`);
      if (!reply.ok) {
        if (reply.status === 401 || reply.status === 403) {
          setLiveStatus('error', `Auth ${reply.status}`);
          setErrorBanner(`PeerPact node authentication failed (${reply.status}): ${formatErrorReply(reply)}`);
        } else {
          setLiveStatus('stale', 'Disconnected');
          setErrorBanner(`Unable to reach local PeerPact node (${reply.status}): ${formatErrorReply(reply)}`);
        }
        return;
      }
      setErrorBanner('');
      setLiveStatus('ok', 'Live');
      const deck = unwrapDeck(reply.body);
      if (deck) {
        const graphSnapshot = uiState.tab === 'graph' ? await fetchGraphSnapshot() : null;
        uiState.graph = graphSnapshot;
        renderDeck(deck, graphSnapshot);
      }
    } catch (err) {
      setLiveStatus('stale', 'Offline');
      setErrorBanner(`Deck refresh failed: ${err?.message || err}`);
    } finally {
      uiState.inFlight = false;
    }
  }

  function switchTab(tabName) {
    uiState.tab = tabName;
    for (const btn of document.querySelectorAll('.tab')) {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    for (const panel of document.querySelectorAll('.tab-body')) {
      panel.classList.toggle('active', panel.id === `tab-${tabName}`);
    }
    if (tabName === 'graph' && uiState.hive) {
      try {
        uiState.hive.refresh();
      } catch (err) {
        console.error('[peer_ui] graph refresh failed:', err);
      }
      void refreshDeck();
    } else if (tabName === 'connect') {
      void refreshTunnelStatus();
    } else if (tabName === 'updates') {
      void refreshVersionInfo(false);
    }
  }

  // ---- R2 + R4: Tunnel & Quick Connect (peerpact-auth) --------------------

  async function copyTextWithFallback(text, label) {
    const val = String(text || '');
    if (!val) return;
    try {
      if (typeof navigator !== 'undefined' && navigator?.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(val);
        showToast(`${label} copied to clipboard`);
        return;
      }
    } catch {
      // Fall through to manual copy guidance.
    }
    showToast(`Clipboard unavailable: select and copy ${label} manually`);
  }

  function setTunnelProviderView(provider) {
    uiState.tunnelProvider = provider === 'tailscale' ? 'tailscale' : 'cloudflare';
    $('tunnel-cf-panel')?.classList.toggle('hidden', uiState.tunnelProvider !== 'cloudflare');
    $('tunnel-ts-panel')?.classList.toggle('hidden', uiState.tunnelProvider !== 'tailscale');
    for (const btn of document.querySelectorAll('[data-tunnel-provider]')) {
      const active = btn.getAttribute('data-tunnel-provider') === uiState.tunnelProvider;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  function syncCloudflareModeFields() {
    const mode = $('tunnel-cf-mode')?.value || 'quick';
    $('tunnel-cf-token-row')?.classList.toggle('hidden', mode !== 'named');
  }

  function renderTunnelCard(status) {
    if (!status || typeof status !== 'object') return;
    uiState.tunnel = status;
    const pill = $('tunnel-status-pill');
    const st = String(status.status || (status.enabled ? 'active' : 'stopped'));
    if (pill) {
      pill.textContent = st;
      pill.className = `badge ${st === 'active' || status.healthy ? 'ok' : (st === 'error' ? 'error' : '')}`;
    }

    const effective = String(status.effective_url || status.public_url || status.static_url || '').trim();
    const isTunnelActive = Boolean(status.enabled && (st === 'active' || st === 'degraded') && effective);
    const urlEl = $('tunnel-effective-url');
    if (urlEl) urlEl.textContent = effective || 'Not active';
    const copyBtn = $('tunnel-copy-url-btn');
    if (copyBtn) copyBtn.disabled = !effective;

    const meta = $('tunnel-meta');
    if (meta) {
      const items = [];
      if (status.provider) items.push(el('span', 'badge', `provider:${status.provider}`));
      if (status.mode) items.push(el('span', 'badge', `mode:${status.mode}`));
      if (status.tailscale_mode) items.push(el('span', 'badge', `ts:${status.tailscale_mode}`));
      if (status.ingress_port) items.push(el('span', 'mono', `ingress:127.0.0.1:${status.ingress_port}`));
      if (status.has_token) items.push(el('span', 'badge', 'token:saved'));
      if (status.pid) items.push(el('span', 'mono', `pid:${status.pid}`));
      meta.replaceChildren(...items);
    }

    const errBanner = $('tunnel-error-banner');
    if (errBanner) {
      if (status.last_error) {
        errBanner.textContent = String(status.last_error);
        errBanner.classList.remove('hidden');
      } else {
        errBanner.textContent = '';
        errBanner.classList.add('hidden');
      }
    }

    const tabBadge = $('connect-tunnel-badge');
    if (tabBadge) {
      tabBadge.classList.toggle('hidden', !isTunnelActive);
      if (isTunnelActive) tabBadge.textContent = status.provider === 'tailscale' ? 'ts' : 'cf';
    }

    const exportBadge = $('auth-export-tunnel-badge');
    if (exportBadge) {
      if (isTunnelActive) {
        exportBadge.textContent = `Will embed active tunnel URL: ${effective}`;
        exportBadge.className = 'badge ok';
        exportBadge.dataset.source = 'tunnel';
      } else if (exportBadge.dataset.source !== 'export-relay') {
        exportBadge.textContent = '';
        exportBadge.className = 'badge hidden';
        delete exportBadge.dataset.source;
      }
    }
  }

  function renderTailscaleCheck(info) {
    const box = $('tunnel-ts-info');
    if (!box || !info || typeof info !== 'object') return;
    uiState.tailscaleCheck = info;
    const frag = document.createDocumentFragment();
    const pills = el('div', 'pill-row');
    pills.appendChild(el('span', `badge ${info.installed ? 'ok' : 'error'}`, info.installed ? 'installed' : 'not installed'));
    pills.appendChild(el('span', `badge ${info.running ? 'ok' : 'warning'}`, info.running ? 'running' : 'stopped'));
    pills.appendChild(el('span', `badge ${info.logged_in ? 'ok' : 'warning'}`, info.logged_in ? 'logged in' : 'logged out'));
    if (info.funnel_ready) pills.appendChild(el('span', 'badge ok', 'funnel ready'));
    if (info.backend_state) pills.appendChild(el('span', 'badge', `state:${info.backend_state}`));
    frag.appendChild(pills);

    const details = [];
    if (info.dns_name) details.push(`DNS: ${info.dns_name}`);
    if (info.public_url) details.push(`URL: ${info.public_url}`);
    if (info.last_error) details.push(`Note: ${info.last_error}`);
    if (details.length > 0) frag.appendChild(el('div', 'card-meta mono', details.join(' · ')));

    if (info.auth_url && /^https?:\/\//i.test(String(info.auth_url))) {
      const linkRow = el('div', 'card-meta');
      linkRow.appendChild(el('span', '', 'Login URL: '));
      const a = el('a', 'mono', info.auth_url);
      a.href = String(info.auth_url);
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      linkRow.appendChild(a);
      frag.appendChild(linkRow);
    }
    box.replaceChildren(frag);
  }

  async function refreshTunnelStatus() {
    try {
      const reply = await apiGet('/api/tunnel/status');
      if (!reply.ok) return;
      const status = unwrapDeck(reply.body);
      if (status) renderTunnelCard(status);
    } catch {
      // Ignore silent background tunnel poll errors when offline or unconfigured.
    }
  }

  // ---- R5: Version & Update Management ------------------------------------

  function renderInlineCodeNodes(container, text) {
    const raw = String(text || '');
    const parts = raw.split(/(`[^`]+`)/g);
    for (const part of parts) {
      if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
        container.appendChild(el('code', '', part.slice(1, -1)));
      } else if (part) {
        container.appendChild(document.createTextNode(part));
      }
    }
    return container;
  }

  function renderChangelog(info) {
    const viewer = $('changelog-viewer');
    if (!viewer) return;
    let releases = [];
    if (Array.isArray(info?.changelog) && info.changelog.length > 0) {
      releases = info.changelog;
    } else if (typeof info?.changelog === 'string' && info.changelog.trim()) {
      releases = parseChangelogMarkdown(info.changelog);
    } else if (typeof info?.changelog_md === 'string' && info.changelog_md.trim()) {
      releases = parseChangelogMarkdown(info.changelog_md);
    } else if (Array.isArray(info?.local_changelog) && info.local_changelog.length > 0) {
      releases = info.local_changelog;
    } else if (typeof info?.local_changelog === 'string' && info.local_changelog.trim()) {
      releases = parseChangelogMarkdown(info.local_changelog);
    }

    if (releases.length === 0) {
      renderEmpty(viewer, 'No changelog entries available.');
      return;
    }

    const frag = document.createDocumentFragment();
    for (const rel of releases) {
      const heading = rel.date ? `${rel.version || 'Release'} — ${rel.date}` : String(rel.version || 'Release');
      frag.appendChild(el('h4', '', heading));
      for (const sec of Array.isArray(rel.sections) ? rel.sections : []) {
        const secTitle = String(sec?.title || sec?.heading || '').trim();
        if (secTitle) frag.appendChild(el('div', 'field-label', secTitle));
        const ul = el('ul');
        for (const item of Array.isArray(sec?.items) ? sec.items : []) {
          const li = el('li');
          renderInlineCodeNodes(li, item);
          ul.appendChild(li);
        }
        frag.appendChild(ul);
      }
      if (!Array.isArray(rel.sections) && Array.isArray(rel.items)) {
        const ul = el('ul');
        for (const item of rel.items) {
          const li = el('li');
          renderInlineCodeNodes(li, item);
          ul.appendChild(li);
        }
        frag.appendChild(ul);
      }
    }
    viewer.replaceChildren(frag);
  }

  function renderVersionInfo(info) {
    if (!info || typeof info !== 'object') return;
    uiState.versionInfo = info;
    const hasUpdate = Boolean(info.has_update);
    const badge = $('updates-badge');
    if (badge) {
      badge.classList.toggle('hidden', !hasUpdate);
      if (hasUpdate) badge.textContent = '1';
    }

    if ($('ver-current')) $('ver-current').textContent = String(info.current_version || '---');
    if ($('ver-latest')) $('ver-latest').textContent = String(info.latest_version || info.current_version || '---');
    if ($('ver-checked-at')) {
      $('ver-checked-at').textContent = info.checked_at_ms ? new Date(Number(info.checked_at_ms)).toLocaleString() : 'just now';
    }

    const pill = $('ver-status-pill');
    if (pill) {
      if (hasUpdate) {
        pill.textContent = 'Update available';
        pill.className = 'badge warning';
      } else if (info.offline) {
        pill.textContent = 'Offline (local)';
        pill.className = 'badge';
      } else {
        pill.textContent = 'Up to date';
        pill.className = 'badge ok';
      }
    }

    const relBox = $('ver-release-link');
    if (relBox) {
      if (info.release_url && /^https?:\/\//i.test(String(info.release_url))) {
        const a = el('a', 'mono', info.release_url);
        a.href = String(info.release_url);
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        relBox.replaceChildren(a);
      } else {
        relBox.textContent = String(info.source || 'local');
      }
    }

    const errBanner = $('ver-error-banner');
    if (errBanner) {
      if (info.error) {
        errBanner.textContent = String(info.error);
        errBanner.classList.remove('hidden');
      } else {
        errBanner.textContent = '';
        errBanner.classList.add('hidden');
      }
    }

    renderChangelog(info);
  }

  async function refreshVersionInfo(forceCheck = false) {
    try {
      const reply = forceCheck
        ? await apiPost('/api/actions/version-check', {})
        : await apiGet('/api/version');
      if (!reply.ok) {
        if (forceCheck) showToast(`Version check failed: ${formatErrorReply(reply)}`);
        return;
      }
      const info = unwrapDeck(reply.body);
      if (info) renderVersionInfo(info);
    } catch {
      if (forceCheck) showToast('Version check failed');
    }
  }

  function renderUpdateLog(result) {
    const logHost = $('update-result-log');
    if (!logHost) return;
    const data = unwrapDeck(result) || {};
    const entry = el('div', 'update-log-entry');
    const mode = String(data.mode || 'incremental');
    const dryRun = Boolean(data.dry_run);
    const updated = Array.isArray(data.files_updated)
      ? data.files_updated
      : (Array.isArray(data.updated_files)
        ? data.updated_files
        : (Array.isArray(data.copied_files) ? data.copied_files : []));
    const unchanged = Array.isArray(data.files_unchanged) ? data.files_unchanged : [];
    const removed = Array.isArray(data.files_removed)
      ? data.files_removed
      : (Array.isArray(data.removed_files) ? data.removed_files : []);
    const updatedCount = Number.isFinite(Number(data.updated_count)) ? Number(data.updated_count) : updated.length;
    const removedCount = Number.isFinite(Number(data.removed_count)) ? Number(data.removed_count) : removed.length;

    const header = el('strong', '', `${dryRun ? '[Dry Run] ' : ''}Update (${mode}) completed`);
    entry.appendChild(header);
    const summaryParts = [];
    if (data.target_dir) summaryParts.push(`target: ${data.target_dir}`);
    summaryParts.push(`updated: ${updatedCount}`);
    if (Array.isArray(data.files_unchanged)) summaryParts.push(`unchanged: ${unchanged.length}`);
    summaryParts.push(`removed: ${removedCount}`);
    if (Number.isFinite(Number(data.total_files))) summaryParts.push(`total: ${Number(data.total_files)}`);
    entry.appendChild(el('div', 'card-meta mono', summaryParts.join(' · ')));

    const steps = Array.isArray(data.steps) && data.steps.length > 0
      ? data.steps.map((s) => String(s))
      : (() => {
          const out = [];
          const verbUpdate = dryRun ? 'Would update' : 'Updated';
          const verbRemove = dryRun ? 'Would remove' : 'Removed';
          for (const rel of removed.slice(0, 15)) out.push(`${verbRemove}: ${rel}`);
          if (removed.length > 15) out.push(`...and ${removed.length - 15} more removed`);
          for (const rel of updated.slice(0, 15)) out.push(`${verbUpdate}: ${rel}`);
          if (updated.length > 15) out.push(`...and ${updated.length - 15} more updated`);
          if (out.length === 0) out.push(`No file changes required (${unchanged.length} unchanged)`);
          return out;
        })();

    if (steps.length > 0) {
      const ul = el('ul', 'gate-findings');
      for (const s of steps) ul.appendChild(el('li', 'mono', s));
      entry.appendChild(ul);
    }
    if (data.restart_required || data.restart_guidance) {
      entry.appendChild(el('div', 'card-body', String(data.restart_guidance || 'Restart sidecar / reload Antigravity plugin if sidecar scripts changed.')));
    }
    logHost.replaceChildren(entry);
  }

  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  $('refresh-btn').addEventListener('click', () => {
    void refreshDeck();
  });

  $('project-filter').addEventListener('change', (ev) => {
    uiState.projectFilter = String(ev.target.value || '');
    void refreshDeck();
  });

  $('kill-switch-btn').addEventListener('click', async () => {
    const engage = !Boolean(uiState.deck?.killed);
    const btn = $('kill-switch-btn');
    btn.disabled = true;
    const res = await apiPost('/api/actions/kill-switch', { engage });
    btn.disabled = false;
    if (!res.ok) {
      showToast(`Kill-switch failed: ${formatErrorReply(res)}`);
      return;
    }
    showToast(engage ? 'Kill-switch engaged' : 'Kill-switch released');
    await refreshDeck();
  });

  $('auto-handoff-toggle')?.addEventListener('change', async (event) => {
    if (uiState.settingsInFlight) return;
    const toggle = event.target;
    const requested = Boolean(toggle.checked);
    const previous = uiState.deck?.sync_settings?.auto_handoff_on_stop !== false;
    uiState.settingsInFlight = true;
    toggle.disabled = true;
    try {
      const projectId = currentProjectId();
      const reply = await apiPost('/api/actions/sync-settings', { auto_handoff_on_stop: requested, ...(projectId ? { project_id: projectId } : {}) });
      if (!reply.ok) throw new Error(formatErrorReply(reply));
      if (uiState.deck) uiState.deck.sync_settings = { ...uiState.deck.sync_settings, auto_handoff_on_stop: requested };
      showToast(`Automatic stop handoff ${requested ? 'enabled' : 'disabled'}`);
    } catch (error) {
      toggle.checked = previous;
      showToast(`Settings update failed: ${error?.message || error}`);
    } finally {
      uiState.settingsInFlight = false;
      toggle.disabled = false;
    }
  });

  $('board-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const text = $('board-text').value.trim();
    if (!text) return;
    const payload = { text };
    const projectId = $('board-project').value.trim();
    const channel = $('board-channel').value.trim();
    const to = $('board-to').value.trim();
    if (projectId) payload.project_id = projectId;
    if (channel) payload.channel = channel;
    if (to) payload.to = to;
    const res = await apiPost('/api/actions/board-post', payload);
    if (!res.ok) {
      showToast(`Board post failed: ${formatErrorReply(res)}`);
      return;
    }
    $('board-text').value = '';
    showToast('Board message posted');
    await refreshDeck();
  });

  $('workflow-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const mode = $('wf-mode').value;
    const goal = $('wf-goal').value.trim();
    if (!goal) return;
    const payload = { mode, goal };
    const projectId = $('wf-project').value.trim();
    const channel = $('wf-channel').value.trim();
    const rawPaths = $('wf-paths').value.trim();
    if (projectId) payload.project_id = projectId;
    if (channel) payload.channel = channel;
    if (rawPaths) {
      payload.owned_paths = rawPaths.split(',').map((s) => s.trim()).filter(Boolean);
    }
    for (const [id, key] of [['wf-roles', 'roles'], ['wf-groups', 'groups']]) {
      const values = $(id)?.value.split(',').map((value) => value.trim()) || [];
      if (values.some(Boolean)) payload[key] = values;
    }
    for (const [id, key] of [['wf-coordinator-role', 'coordinator_role'], ['wf-sharded-prefix', 'sharded_prefix']]) {
      const value = $(id)?.value.trim();
      if (value) payload[key] = value;
    }
    payload.verify_gate = Boolean($('wf-verify-gate')?.checked);
    const res = await apiPost('/api/actions/workflow-run', payload);
    if (!res.ok) {
      showToast(`Workflow start failed: ${formatErrorReply(res)}`);
      return;
    }
    $('wf-goal').value = '';
    showToast(`Started ${mode} workflow`);
    await refreshDeck();
  });

  $('node-profile-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const ai_model = $('node-profile-model')?.value.trim() || '';
    const ai_provider = $('node-profile-provider')?.value.trim() || '';
    const adapter = $('node-profile-adapter')?.value.trim() || '';
    if (!ai_model) {
      showToast('Enter an AI model name');
      return;
    }
    const btn = $('node-profile-save');
    if (btn) btn.disabled = true;
    const payload = { ai_model };
    if (ai_provider) payload.ai_provider = ai_provider;
    if (adapter) payload.adapter = adapter;
    const res = await apiPost('/api/actions/node-profile', payload);
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Model update failed: ${formatErrorReply(res)}`);
      return;
    }
    showToast(`Local AI model set to ${ai_model}`);
    await refreshDeck();
  });

  for (const btn of document.querySelectorAll('[data-tunnel-provider]')) {
    btn.addEventListener('click', () => setTunnelProviderView(btn.getAttribute('data-tunnel-provider')));
  }

  $('tunnel-cf-mode')?.addEventListener('change', () => syncCloudflareModeFields());

  $('tunnel-copy-url-btn')?.addEventListener('click', () => {
    const url = $('tunnel-effective-url')?.textContent || '';
    if (url && url !== 'Not active') void copyTextWithFallback(url, 'Tunnel URL');
  });

  $('tunnel-cf-panel')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const mode = $('tunnel-cf-mode')?.value || 'quick';
    const static_url = $('tunnel-cf-static-url')?.value.trim() || '';
    const token = $('tunnel-cf-token')?.value.trim() || '';
    const auto_restart = Boolean($('tunnel-cf-autorestart')?.checked);
    const payload = { mode, auto_restart };
    if (static_url) payload.static_url = static_url;
    if (token) payload.token = token;
    const btn = $('tunnel-cf-start-btn');
    if (btn) btn.disabled = true;
    const res = await apiPost('/api/actions/tunnel-cloudflare', payload);
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Cloudflare tunnel failed: ${formatErrorReply(res)}`);
      return;
    }
    if ($('tunnel-cf-token')) $('tunnel-cf-token').value = '';
    const status = unwrapDeck(res.body);
    if (status) renderTunnelCard(status);
    showToast('Cloudflare tunnel started');
    await refreshDeck();
  });

  async function stopActiveTunnel() {
    const res = await apiPost('/api/actions/tunnel-disable', {});
    if (!res.ok) {
      showToast(`Stop tunnel failed: ${formatErrorReply(res)}`);
      return;
    }
    const status = unwrapDeck(res.body);
    if (status) renderTunnelCard(status);
    showToast('Tunnel stopped');
    await refreshDeck();
  }

  $('tunnel-stop-btn')?.addEventListener('click', () => { void stopActiveTunnel(); });
  $('tunnel-ts-stop-btn')?.addEventListener('click', () => { void stopActiveTunnel(); });

  $('tunnel-ts-check-btn')?.addEventListener('click', async () => {
    const btn = $('tunnel-ts-check-btn');
    if (btn) btn.disabled = true;
    const res = await apiGet('/api/tunnel/tailscale-check');
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Tailscale check failed: ${formatErrorReply(res)}`);
      return;
    }
    const info = unwrapDeck(res.body);
    if (info) renderTailscaleCheck(info);
  });

  $('tunnel-ts-panel')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const tailscale_mode = $('tunnel-ts-mode')?.value || 'funnel';
    const auto_restart = Boolean($('tunnel-ts-autorestart')?.checked);
    const btn = $('tunnel-ts-start-btn');
    if (btn) btn.disabled = true;
    const res = await apiPost('/api/actions/tunnel-tailscale', { tailscale_mode, auto_restart });
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Tailscale start failed: ${formatErrorReply(res)}`);
      return;
    }
    const status = unwrapDeck(res.body);
    if (status) renderTunnelCard(status);
    showToast(`Tailscale ${tailscale_mode} started`);
    await refreshDeck();
  });

  $('auth-export-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const format = $('auth-export-format')?.value || 'md';
    const ttl_secs = Number($('auth-export-ttl')?.value || 86400);
    const display_name = $('auth-export-name')?.value.trim() || '';
    const endpoint = $('auth-export-endpoint')?.value.trim() || '';
    const project_id = $('auth-export-project')?.value.trim() || '';
    const payload = { format, ttl_secs };
    if (display_name) payload.display_name = display_name;
    if (endpoint) payload.endpoint = endpoint;
    if (project_id) payload.project_id = project_id;
    const btn = $('auth-export-btn');
    if (btn) btn.disabled = true;
    const res = await apiPost('/api/actions/auth-export', payload);
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Export failed: ${formatErrorReply(res)}`);
      return;
    }
    const data = unwrapDeck(res.body) || {};
    const out = $('auth-export-output');
    if (out) out.value = String(data.card_text || '');
    const copyBtn = $('auth-export-copy-btn');
    if (copyBtn) copyBtn.disabled = !out?.value;
    const badge = $('auth-export-tunnel-badge');
    if (badge && (data.tunnel_injected || data.relay_url)) {
      badge.textContent = data.tunnel_injected
        ? `Tunnel injected: ${data.relay_url || ''}`
        : `Relay URL: ${data.relay_url}`;
      badge.className = 'badge ok';
      badge.dataset.source = data.tunnel_injected ? 'tunnel' : 'export-relay';
    }
    showToast('Signed peerpact-auth card generated');
  });

  $('auth-export-copy-btn')?.addEventListener('click', () => {
    const val = $('auth-export-output')?.value || '';
    if (val) void copyTextWithFallback(val, 'peerpact-auth card');
  });

  $('auth-import-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const content = $('auth-import-input')?.value.trim() || '';
    if (!content) {
      showToast('Paste a peerpact-auth card first');
      return;
    }
    const role = normalizeAuthRole($('auth-import-role')?.value);
    const accept_pair = Boolean($('auth-import-accept')?.checked);
    const btn = $('auth-import-btn');
    if (btn) btn.disabled = true;
    const res = await apiPost('/api/actions/auth-import', { content, role, accept_pair });
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Connect failed: ${formatErrorReply(res)}`);
      return;
    }
    const data = unwrapDeck(res.body) || {};
    const resultEl = $('auth-import-result');
    if (resultEl) {
      resultEl.className = 'confirm-box';
      const summary = [
        `Connected peer ${data.display_name || data.peer_fp || 'unknown'} (${data.peer_fp || ''})`,
        `role: ${data.role || role}`,
        data.relay_url ? `relay: ${data.relay_url}` : '',
        data.endpoint ? `endpoint: ${data.endpoint}` : '',
        data.pair_queued ? 'pair handshake queued' : 'pinned',
      ].filter(Boolean).join(' · ');
      resultEl.textContent = summary;
    }
    showToast('Peer card imported and pinned');
    await refreshDeck();
  });

  $('ver-check-btn')?.addEventListener('click', () => {
    void refreshVersionInfo(true);
  });

  $('update-mode-incremental')?.addEventListener('click', () => {
    if ($('update-mode-incremental')) $('update-mode-incremental').checked = true;
    if ($('update-mode-clean')) $('update-mode-clean').checked = false;
  });
  $('update-mode-clean')?.addEventListener('click', () => {
    if ($('update-mode-clean')) $('update-mode-clean').checked = true;
    if ($('update-mode-incremental')) $('update-mode-incremental').checked = false;
  });

  $('update-apply-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const mode = $('update-mode-clean')?.checked ? 'clean' : 'incremental';
    const dry_run = Boolean($('update-dry-run')?.checked);
    const btn = $('update-apply-btn');
    if (btn) btn.disabled = true;
    const res = await apiPost('/api/actions/update-apply', { mode, dry_run });
    if (btn) btn.disabled = false;
    if (!res.ok) {
      showToast(`Update failed: ${formatErrorReply(res)}`);
      return;
    }
    renderUpdateLog(res.body);
    showToast(dry_run ? `Dry-run (${mode}) completed` : `Plugin update (${mode}) applied`);
    void refreshVersionInfo(false);
  });

  function schedulePoll() {
    clearTimeout(uiState.pollTimer);
    uiState.pollTimer = setTimeout(async () => {
      if (!document.hidden) await refreshDeck();
      schedulePoll();
    }, POLL_MS);
  }

  if (globalThis.PeerHive && typeof globalThis.PeerHive.mount === 'function') {
    uiState.hive = globalThis.PeerHive.mount({ isActive: () => uiState.tab === 'graph' });
  }

  syncCloudflareModeFields();
  void refreshDeck();
  void refreshVersionInfo(false);
  schedulePoll();
})();
