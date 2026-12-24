// PeerPact aux-pane sidecar frontend.
// Uses `window.sidecar.fetch` for all actions (including x-sidecar-token),
// host theme tokens synced by preload.js, and strict textContent DOM rendering.

(() => {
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

  function normalizeCallsign(value) {
    const parts = /^@?([^()]+)\(([^()]+)\)$/.exec(String(value || '').trim());
    if (!parts) return '';
    const role = parts[1].trim().toLowerCase();
    const agent = parts[2].trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(role) || !agent || [...agent].length > 128 || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}@()\[\]{}<>]/u.test(agent)) return '';
    return `@${role}(${agent})`;
  }

  function displayCallsign(row) {
    const role = row?.role || (row?.is_self ? 'coordinator' : row?.kind || 'role');
    const label = row?.agent || row?.agent_name || row?.display_name || (row?.kind === 'worker' ? 'Worker' : 'Agent');
    return normalizeCallsign(row?.role_callsign || row?.callsign) || normalizeCallsign(role)
      || normalizeCallsign(`@${role}(${label})`) || '@role(Agent)';
  }

  function cleanTagList(list) {
    return (Array.isArray(list) ? list : []).map((t) => String(t ?? '').trim()).filter(Boolean);
  }

  // Hosted relay health is local connectivity, never remote presence.
  // Unknown/stale is distinct from a failed transport. Legacy servers that do
  // not emit verified presence fields keep their existing presentation.
  function peerPresenceLabel(peer) {
    if (peer?.presence_mode !== 'authenticated') return peer?.online === true ? 'online' : 'offline';
    const state = String(peer?.presence_state || '');
    if (state === 'recent') return peer?.online === true ? 'verified recent' : 'last verified';
    if (state === 'stale') return 'stale';
    return 'unknown';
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
      role_callsign: normalizeCallsign(s.role_callsign || s.callsign),
      trust_state: isSelf ? 'self' : String(s.trust_state || ''),
      activity_state: String(s.activity_state || (s.online ? 'online' : (isSelf ? 'waiting' : 'offline'))),
      presence_mode: String(s.presence_mode || ''),
      presence_state: String(s.presence_state || ''),
      presence_label: isSelf ? '' : peerPresenceLabel(s),
      last_verified_at_ms: s.last_verified_at_ms ?? null,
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
    const trustTitle = member.trust_state === 'revoked'
      ? 'Locally revoked trust (this node only; distinct from authorized project-wide ejection)'
      : member.trust_state === 'ejected'
        ? 'Authorized project-wide ejection'
        : 'Trust state';
    push('trust', member.trust_state, trustTitle);
    push('activity', member.activity_state, 'Activity');
    if (member.stalled) push('activity', 'stalled', 'Assigned work is idle');
    push('transport', member.transport_path || member.transport_state, 'Transport path');
    push('transport', member.endpoint, 'Direct endpoint');
    if (member.is_self) {
      push('transport', member.listening ? 'listening' : '', 'Peer listener bound');
      push('host', baseName(member.workspace_root) ? `ws:${baseName(member.workspace_root)}` : '', 'Bound workspace');
    } else {
      if (member.presence_mode === 'authenticated') {
        push('seen', member.presence_label, 'Authenticated presence');
        if (member.last_verified_at_ms != null) push('seen', `last verified ${formatAgo(member.last_verified_at_ms, now)}`, 'Last authenticated inbound frame');
      } else {
        push('seen', `last seen ${formatAgo(member.last_seen_at, now)}`, 'Last seen');
      }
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

  function createEventController(deps = {}) {
    const {
      apiGet = async () => ({ ok: false }), apiPost = async () => ({ ok: false }),
      refreshDeck = async () => null, refreshActivePanel = async () => {}, getProjectId = () => '',
      setLiveStatus = () => {}, WebSocketCtor, documentRef, windowRef,
      setTimeoutFn = setTimeout, clearTimeoutFn = clearTimeout, randomFn = Math.random,
      coalesceMs = 75, shouldReconcile = null, longPollTimeoutSec = 240, errorBackoffMinMs = 15000, errorBackoffMaxMs = 30000,
    } = deps;
    let cursorSeq = 0; let projectionEpoch = 0; let originDeviceFp = '';
    let projectGeneration = 0; let socketGeneration = 0; let socket = null; let abortController = null;
    let stopped = false; let started = false; let hidden = false; let mode = 'idle'; let errors = 0; let timer = 0; let coalesceTimer = 0;
    let wsOpenTimer = 0; let yieldTimer = 0; let yieldResolve = null; let refreshInFlight = false; let refreshPending = false; let pendingAck = []; let pendingReset = false; let refreshPromise = null;
    let droppedEvents = 0; const seenKeys = new Set(); const seenOrder = []; const dirtyKeys = new Set();
    const project = () => String(getProjectId() || '').trim();
    const loopbackWs = (value) => typeof value === 'string' && /^ws:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\/ui\/events\/ws$/i.test(value) && (!windowRef?.location?.host || value.split('/')[2] === windowRef.location.host);
    const clearTimer = () => { if (timer) clearTimeoutFn(timer); timer = 0; };
    const clearYield = () => {
      if (yieldTimer) clearTimeoutFn(yieldTimer);
      yieldTimer = 0;
      if (yieldResolve) { const resolve = yieldResolve; yieldResolve = null; resolve(); }
    };
    const send = (frame) => { try { if (socket?.readyState === 1) socket.send(JSON.stringify(frame)); } catch { /* socket closed */ } };
    const syncFromDeck = (raw, syncOptions = {}) => {
      const deck = raw?.data && typeof raw.data === 'object' ? raw.data : raw;
      if (!deck || typeof deck !== 'object') return;
      const previousOrigin = originDeviceFp;
      const seq = Number(deck.event_head_seq ?? deck.ui_event_seq);
      if (Number.isFinite(seq) && seq >= 0) cursorSeq = syncOptions.allowReset ? Math.floor(seq) : Math.max(cursorSeq, Math.floor(seq));
      const epoch = Number(deck.projection_epoch);
      if (Number.isFinite(epoch) && epoch >= 0) projectionEpoch = Math.floor(epoch);
      if (typeof deck.origin_device_fp === 'string' && deck.origin_device_fp) originDeviceFp = deck.origin_device_fp;
      if (syncOptions.allowReset || (previousOrigin && originDeviceFp && previousOrigin !== originDeviceFp)) {
        seenKeys.clear(); seenOrder.length = 0; pendingAck.length = 0;
      }
      const dropped = Number(deck.ui_dropped_events ?? deck.dropped_events);
      if (Number.isFinite(dropped) && dropped >= 0) {
        droppedEvents = syncOptions.allowReset ? Math.floor(dropped) : Math.max(droppedEvents, Math.floor(dropped));
      }
    };
    const refresh = (refreshOptions = {}) => {
      if (refreshInFlight) { refreshPending = true; if (refreshOptions.allowReset) pendingReset = true; return refreshPromise; }
      refreshInFlight = true;
      refreshPromise = (async () => {
        try {
          do {
            refreshPending = false;
            const allowReset = Boolean(refreshOptions.allowReset || pendingReset);
            pendingReset = false;
            refreshOptions = {};
            const generation = projectGeneration;
            const ackBatch = pendingAck.slice();
            const snapshot = await refreshDeck();
            if (stopped) return;
            if (generation !== projectGeneration) { refreshPending = true; continue; }
            syncFromDeck(snapshot, { allowReset });
            await refreshActivePanel();
            if (stopped) return;
            if (generation !== projectGeneration) { refreshPending = true; continue; }
            if (!allowReset && ackBatch.length) {
              pendingAck.splice(0, ackBatch.length);
              send({ type: 'ack', ui_event_seq: Math.max(...ackBatch) });
            }
            dirtyKeys.clear();
          } while (refreshPending && !stopped);
        } catch {
          setLiveStatus('stale', 'Offline');
        } finally {
          refreshInFlight = false;
          refreshPromise = null;
        }
      })();
      return refreshPromise;
    };
    const resubscribe = () => send({ type: 'resubscribe', since_seq: cursorSeq, projection_epoch: projectionEpoch, project_id: project() });
    const fullResync = async () => { await refresh({ allowReset: true }); if (mode === 'ws') resubscribe(); };
    const consumeEvent = (event) => {
      if (!event || typeof event !== 'object') return;
      const seq = Number(event.ui_event_seq);
      if (!Number.isFinite(seq) || seq <= 0) { void refresh(); return; }
      const fp = String(event.origin_device_fp || originDeviceFp || '');
      const key = `${fp}:${Math.floor(seq)}`;
      dirtyKeys.add(`${event.panel || ''}:${event.project_id || ''}:${event.entity_id || ''}`);
      cursorSeq = Math.max(cursorSeq, Math.floor(seq));
      if (seenKeys.has(key)) return;
      seenKeys.add(key); seenOrder.push(key);
      if (seenOrder.length > 2048) seenKeys.delete(seenOrder.shift());
      pendingAck.push(Math.floor(seq));
      if (coalesceTimer) return;
      coalesceTimer = setTimeoutFn(() => { coalesceTimer = 0; void refresh(); }, coalesceMs);
    };
    const failBackoff = () => {
      errors += 1;
      if (shouldReconcile) setLiveStatus('stale', 'Reconnecting');
      const span = Math.max(0, errorBackoffMaxMs - errorBackoffMinMs);
      const delay = errorBackoffMinMs + Math.floor(Math.max(0, Math.min(0.999999, Number(randomFn()) || 0)) * span);
      clearTimer(); timer = setTimeoutFn(async () => {
        timer = 0;
        // Reconcile only following explicit transport failure, never an idle timer loop.
        if (shouldReconcile?.()) await refresh();
        if (!stopped && !hidden) void connect();
      }, delay);
    };
    const stopTransport = () => {
      if (abortController) { abortController.abort(); abortController = null; }
      const old = socket; socket = null; socketGeneration += 1;
      if (wsOpenTimer) clearTimeoutFn(wsOpenTimer); wsOpenTimer = 0;
      try { old?.close(1000, 'pause'); } catch { /* already closed */ }
      clearTimer(); clearYield(); if (coalesceTimer) clearTimeoutFn(coalesceTimer); coalesceTimer = 0;
    };
    const pollLoop = async (generation) => {
      if (stopped || hidden || generation !== projectGeneration) return;
      mode = 'poll';
      while (!stopped && !hidden && generation === projectGeneration && mode === 'poll') {
        const requestAbort = new AbortController();
        abortController = requestAbort;
        const pollStartedAt = Date.now();
        try {
          const query = new URLSearchParams({ since: String(cursorSeq), timeout: String(longPollTimeoutSec) });
          if (projectionEpoch > 0) query.set('projection_epoch', String(projectionEpoch));
          if (project()) query.set('project_id', project());
          const reply = await apiGet(`/api/events/next?${query}`, { signal: requestAbort.signal });
          if (abortController === requestAbort) abortController = null;
          if (generation !== projectGeneration || stopped || hidden) return;
          if (!reply?.ok) throw new Error('event poll failed');
          errors = 0;
          if (shouldReconcile) setLiveStatus('ok', 'Live');
          const body = reply.body?.data ?? reply.body ?? {};
          const needsResync = body.resync_required || (body.projection_epoch != null && projectionEpoch && body.projection_epoch !== projectionEpoch)
              || (body.origin_device_fp && originDeviceFp && body.origin_device_fp !== originDeviceFp)
              || Number(body.dropped_events || 0) > droppedEvents;
          if (needsResync) {
            if (body.projection_epoch != null) projectionEpoch = Number(body.projection_epoch);
            if (body.origin_device_fp) originDeviceFp = body.origin_device_fp;
            droppedEvents = Math.max(droppedEvents, Number(body.dropped_events || 0));
            await fullResync();
          } else if (body.event) consumeEvent(body.event);
          if (!body.event && !needsResync && Date.now() - pollStartedAt < 1000 && !stopped && !hidden && generation === projectGeneration) {
            await new Promise((resolve) => {
              yieldResolve = resolve;
              yieldTimer = setTimeoutFn(() => { yieldTimer = 0; yieldResolve = null; resolve(); }, 50);
            });
          }
        } catch (err) {
          if (abortController === requestAbort) abortController = null;
          if (generation !== projectGeneration || stopped || hidden || err?.name === 'AbortError') return;
          failBackoff(); return;
        }
      }
    };
    const connect = async () => {
        if (stopped || hidden) return;
      const generation = projectGeneration;
      if (typeof WebSocketCtor !== 'function') { void pollLoop(generation); return; }
      try {
        const reply = await apiPost('/api/actions/events-subscribe', {});
        if (stopped || hidden || generation !== projectGeneration) return;
        const data = reply?.body?.data;
        if (!reply?.ok || !loopbackWs(data?.ws_url)) { void pollLoop(generation); return; }
        if (socket) { try { socket.close(1000, 'reconnect'); } catch { /* closed */ } socket = null; }
        mode = 'ws'; errors = 0;
        const myGeneration = ++socketGeneration;
        const ws = new WebSocketCtor(data.ws_url); socket = ws;
        wsOpenTimer = setTimeoutFn(() => {
          wsOpenTimer = 0;
          if (myGeneration !== socketGeneration || socket !== ws) return;
          socket = null; socketGeneration += 1;
          try { ws.close(); } catch { /* unavailable */ }
          if (!stopped && !hidden) void pollLoop(generation);
        }, 5000);
        ws.onopen = () => {
          if (myGeneration !== socketGeneration || socket !== ws) return;
          const hello = { type: 'hello', protocol_version: 1, since_seq: cursorSeq, projection_epoch: projectionEpoch, project_id: project() };
          if (data.auth_mode === 'ticket' && typeof data.ticket === 'string') hello.ticket = data.ticket;
          ws.send(JSON.stringify(hello));
        };
        ws.onmessage = (event) => {
          if (myGeneration !== socketGeneration || socket !== ws) return;
          let frame; try { frame = JSON.parse(event.data); } catch { return; }
          if (frame.type === 'snapshot-meta' || frame.type === 'synchronized') {
            if (wsOpenTimer) clearTimeoutFn(wsOpenTimer); wsOpenTimer = 0;
            const prevFp = originDeviceFp;
            const prevEpoch = projectionEpoch;
            syncFromDeck(frame);
            if ((prevFp && frame.origin_device_fp && frame.origin_device_fp !== prevFp)
                || (prevEpoch && frame.projection_epoch != null && Number(frame.projection_epoch) !== prevEpoch)) void fullResync();
            return;
          }
          if (frame.type === 'snapshot-required') { if (wsOpenTimer) clearTimeoutFn(wsOpenTimer); wsOpenTimer = 0; void fullResync(); return; }
          if (frame.type === 'invalidate') {
            const ev = frame.event || {};
            if (ev.projection_epoch && projectionEpoch && ev.projection_epoch !== projectionEpoch) { void fullResync(); return; }
            if (ev.origin_device_fp && originDeviceFp && ev.origin_device_fp !== originDeviceFp) { void fullResync(); return; }
            consumeEvent(ev);
          }
        };
        ws.onclose = () => {
          if (myGeneration !== socketGeneration || stopped || hidden) return;
          if (wsOpenTimer) clearTimeoutFn(wsOpenTimer); wsOpenTimer = 0;
          socket = null; mode = 'poll'; void pollLoop(generation);
        };
        ws.onerror = () => { if (myGeneration === socketGeneration && socket === ws) { try { ws.close(); } catch { /* ignored */ } } };
      } catch { if (!stopped && !hidden && generation === projectGeneration) void pollLoop(generation); }
    };
    const onVisibility = () => {
      hidden = Boolean(documentRef?.hidden);
      if (hidden) stopTransport();
      else { void refresh().finally(() => { if (!stopped && !hidden) { void connect(); } }); }
    };
    const onPageHide = () => controller.stop();
    const controller = {
      start() {
        if (stopped || started) return;
        started = true;
        hidden = Boolean(documentRef?.hidden);
        documentRef?.addEventListener?.('visibilitychange', onVisibility);
        windowRef?.addEventListener?.('pagehide', onPageHide);
        windowRef?.addEventListener?.('beforeunload', onPageHide);
        if (!hidden) { void connect(); }
      },
      stop() {
        if (stopped) return;
        stopped = true; started = false; stopTransport();
        documentRef?.removeEventListener?.('visibilitychange', onVisibility);
        windowRef?.removeEventListener?.('pagehide', onPageHide);
        windowRef?.removeEventListener?.('beforeunload', onPageHide);
      },
      syncFromDeck,
      onProjectChanged() {
        projectGeneration += 1; stopTransport();
        void refresh().finally(() => { if (!stopped && !hidden) { void connect(); } });
      },
      getState: () => ({ cursorSeq, projectionEpoch, originDeviceFp, projectGeneration, mode }),
    };
    return controller;
  }

  function buildHandoffCapsuleFromValues(values = {}, now = Date.now()) {
    const text = (key, fallback = '') => String(values[key] ?? fallback).trim();
    const omissionNote = text('omission_note');
    return {
      capsule_version: 2,
      capsule_id: text('capsule_id'),
      team_session_id: text('team_session_id'),
      task_id: text('task_id'),
      source_machine_fp: text('source_machine_fp'),
      source_teammate: text('source_teammate'),
      sanitized_local_session_ref: text('sanitized_local_session_ref'),
      destination_intent: text('destination_intent', 'create_with_handoff'),
      policy_generation: Number(values.policy_generation || 0),
      lifecycle_generation: 1,
      summary: text('summary').slice(0, 4096),
      evidence_refs: [],
      delta_ref: null,
      omission_report: {
        no_native_resume: true,
        missing_tool_outputs: 0,
        truncated_items: 0,
        redacted_items: 0,
        unknown_items: 0,
        unverified_steps: omissionNote ? [omissionNote] : [],
        residual_process_state: 'none',
        residual_worktree_state: 'none',
        entries: [{ category: 'no_native_resume', detail: omissionNote || 'Prepared by PeerUI' }],
      },
      idempotency_key: `${text('capsule_id')}:${now}`,
      created_at_ms: now,
      expires_at_ms: now + 3600000,
      sender_signature_hex: '',
    };
  }

  function handoffCapsuleRequiredFieldsMissing(capsule) {
    const requiredFields = [
      'capsule_id', 'team_session_id', 'task_id', 'source_machine_fp',
      'source_teammate', 'sanitized_local_session_ref', 'destination_intent',
      'summary', 'idempotency_key',
    ];
    return requiredFields.some((field) => capsule?.[field] === '' || capsule?.[field] === undefined);
  }

  function renderHandoffOutcomeToDom(documentRef, outcome, fallbackCapsule = null) {
    if (!outcome || typeof outcome !== 'object' || !documentRef) return;
    const bounded = (value) => {
      const text = String(value ?? '');
      return text.length > 4096 ? `${text.slice(0, 4096)}…` : text;
    };
    const decision = outcome.decision;
    const decisionText = typeof decision === 'string'
      ? decision
      : decision && typeof decision === 'object' ? JSON.stringify(decision) : String(decision ?? 'unknown');
    const omission = outcome.omission_report ?? outcome.omissions ?? outcome.omission
      ?? fallbackCapsule?.omission_report ?? '';
    const setText = (id, value) => {
      const node = documentRef.getElementById?.(id);
      if (node) node.textContent = bounded(value);
    };
    setText('handoff-v2-decision', decisionText);
    setText('handoff-v2-receipt-state', outcome.state ?? 'unknown');
    setText('handoff-v2-duplicate', String(outcome.duplicate === true));
    setText('handoff-v2-omission-report', typeof omission === 'string' ? omission : JSON.stringify(omission || {}));
  }

  function formatDeliveryState(state) {
    const raw = String(state || '').trim();
    if (!raw) return '';
    return {
      queued: 'queued',
      relay_acked: 'relay acked',
      peer_acked: 'peer acked',
      recipient_persisted: 'recipient persisted',
      replied: 'replied',
      rejected: 'rejected',
      local_persisted: 'local only',
    }[raw] || raw;
  }

  function deliveryStateClass(state) {
    const raw = String(state || '').trim();
    if (raw === 'replied' || raw === 'recipient_persisted') return 'ok';
    if (raw === 'queued' || raw === 'relay_acked' || raw === 'peer_acked') return 'warning';
    if (raw === 'rejected') return 'error';
    return '';
  }

  const logicApi = {
    createEventController,
    formatDeliveryState,
    deliveryStateClass,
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
    normalizeCallsign,
    displayCallsign,
    parseChangelogMarkdown,
    probeRowKey,
    probePeerFp,
    buildHandoffCapsuleFromValues,
    handoffCapsuleRequiredFieldsMissing,
    renderHandoffOutcomeToDom,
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
    projectRevision: 0,
    loadedProjectRevision: -1,
    boardRenderSignature: null,
    boardDrafts: new Map(),
    boardComposerProject: '',
    deck: null,
    capabilities: {},
    graph: null,
    tunnel: null,
    tunnelProvider: 'cloudflare',
    tunnelRevision: 0,
    tailscaleCheck: null,
    versionInfo: null,
    deckPromise: null,
    refreshPending: false,
    toastTimer: 0,
    tagDrafts: new Map(),
    membersSig: '',
    hive: null,
    settingsInFlight: false,
    sessions: [],
    language: 'en',
    callsign: '',
    meshRevision: 0,
    probeRows: [],
    ephemeralProbeRows: new Map(),
    sessionRevision: 0,
    sessionCursor: null,
    opsRevision: 0,
    harnessRevision: 0,
    permissionDirty: false,
    refreshInFlight: false,
    updateInFlight: false,
    providerBridge: null,
    providerObserveTarget: null,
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

  async function parseApiResponse(res) {
    const status = Number(res?.status) || 502;
    const raw = await res.text();
    if (!raw.trim()) return { status, ok: false, body: { ok: false, error: 'empty_response' } };
    let body;
    try {
      body = JSON.parse(raw);
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new TypeError('JSON response must be an object');
    } catch {
      return { status, ok: false, body: { ok: false, error: 'invalid_json' } };
    }
    if (res.ok && Object.keys(body).length === 0) return { status, ok: false, body: { ok: false, error: 'empty_response' } };
    if (res.ok && body.ok !== true && body.ok !== false) return { status, ok: false, body: { ok: false, error: 'invalid_json' } };
    return { status, ok: Boolean(res.ok) && body.ok === true, body };
  }

  async function apiGet(path, fetchOpts = {}) {
    const res = await sidecarFetch(path, { method: 'GET', ...fetchOpts });
    return parseApiResponse(res);
  }

  async function apiPost(path, payload) {
    const res = await sidecarFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload ?? {}),
    });
    return parseApiResponse(res);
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
        pauseBtn.addEventListener('click', () => runAction(pauseBtn, async () => {
          const res = await apiPost('/api/actions/task-pause', {
            task_id: task.task_id,
            project_id: task.project_id,
            current_state: task.state,
          });
          if (!res.ok) {
            showToast(`Pause failed: ${formatErrorReply(res)}`);
            return;
          }
          showToast(`Task ${task.task_id} paused`);
          await refreshDeck();
        }));
        actions.appendChild(pauseBtn);
      }
      if (canResumeTask(task)) {
        const resumeBtn = el('button', 'primary-btn sm', 'Resume');
        resumeBtn.type = 'button';
        resumeBtn.dataset.action = 'task-resume';
        resumeBtn.dataset.taskId = String(task.task_id || '');
        resumeBtn.addEventListener('click', () => runAction(resumeBtn, async () => {
          const res = await apiPost('/api/actions/task-resume', {
            task_id: task.task_id,
            project_id: task.project_id,
          });
          if (!res.ok) {
            showToast(`Resume failed: ${formatErrorReply(res)}`);
            return;
          }
          showToast(`Task ${task.task_id} resumed`);
          await refreshDeck();
        }));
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
            row.appendChild(el('span', 'badge callsign-badge', displayCallsign(item)));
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
    return uiState.projectFilter.trim() || String(uiState.deck?.project_id || uiState.deck?.local_node?.project_id || '').trim();
  }

  function hasCapability(name) {
    return uiState.capabilities?.[name] === true;
  }

  function applyCapabilities(raw) {
    uiState.capabilities = raw && typeof raw === 'object' && !Array.isArray(raw) ? { ...raw } : {};
    const browser = $('open-browser-link');
    browser?.classList.toggle('hidden', !hasCapability('open_in_browser'));
    browser?.setAttribute('aria-disabled', String(!hasCapability('open_in_browser')));

    const pluginUpdate = hasCapability('plugin_update');
    const updateInFlight = uiState.updateInFlight === true;
    for (const id of ['update-apply-btn', 'update-dry-run', 'update-mode-incremental', 'update-mode-clean']) {
      const control = $(id);
      if (control) control.disabled = !pluginUpdate || updateInFlight;
    }
    const quick = $('ver-quick-update-btn');
    if (quick) quick.disabled = !pluginUpdate || updateInFlight;
    const releaseAvailable = Boolean(uiState.versionInfo?.release_available ?? uiState.versionInfo?.has_update);
    quick?.classList.toggle('hidden', !pluginUpdate || !releaseAvailable);

    const bound = hasCapability('bound_auth_v2');
    $('bound-auth-controls')?.classList.toggle('hidden', !bound);
    if ($('bound-auth-capability')) {
      $('bound-auth-capability').textContent = bound ? tr('v2 supported','Hỗ trợ v2') : tr('Requires a v2 daemon on both nodes','Cần daemon hỗ trợ v2 trên cả hai nút');
      $('bound-auth-capability').className = bound ? 'badge ok' : 'badge warning';
    }
    const remoteFork = hasCapability('remote_fork');
    $('session-fork-card')?.classList.toggle('hidden', !remoteFork);
    const forkBtn = $('session-fork-btn');
    if (forkBtn) forkBtn.disabled = !remoteFork;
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
      btn.addEventListener('click', () => runAction(btn, () => submitTagEdit(member, 'remove', tag)));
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

    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      return runAction(addBtn, () => submitTagEdit(member, 'add', input.value));
    });
    setBtn.addEventListener('click', () => runAction(setBtn, async () => {
      if (!input.value.trim()) {
        showToast('Enter the tags to set, or use \u00d7 on a tag to remove it');
        return;
      }
      await submitTagEdit(member, 'set', input.value);
    }));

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
    head.appendChild(el('span', 'badge callsign-badge', member.is_self ? uiState.callsign || displayCallsign(member) : displayCallsign(member)));
    const activityLabel = member.presence_mode === 'authenticated' && member.activity_state === 'offline'
      ? member.presence_label : member.activity_state;
    head.appendChild(el('span', `badge ${member.activity_state}`, activityLabel));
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
    renderProbePanel(peers);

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

  function renderProbePanel(peers) {
    const selector = $('probe-peer');
    if (!selector) return;
    const selected = selector.value;
    const fragment = document.createDocumentFragment();
    const allOption = el('option', '', tr('All paired peers', 'Tất cả nút đã ghép đôi'));
    allOption.value = '';
    fragment.appendChild(allOption);
    for (const peer of peers) {
      const fingerprint = String(peer?.fingerprint || '');
      if (!fingerprint) continue;
      const projectId = String(peer?.project_id || '');
      const option = el('option', '', `${peer.display_name || fingerprint} · ${fingerprint.slice(0, 12)}${projectId ? ` · ${projectId}` : ''}`);
      option.value = fingerprint;
      option.dataset.projectId = projectId;
      fragment.appendChild(option);
    }
    selector.replaceChildren(fragment);
    if (peers.some((peer) => String(peer?.fingerprint || '') === selected)) selector.value = selected;
    renderProbeResults(peers);
  }

  function probeStatusClass(status) {
    const code = Number(status);
    if (code >= 200 && code <= 299) return 'ok';
    if (code >= 400 && code <= 499) return 'warning';
    if (code >= 500 && code <= 599) return 'error';
    return '';
  }

  function probePeerFp(row) {
    return String(row?.peer_fp || row?.fingerprint || row?.to || '').trim();
  }

  function probeRowKey(row, projectFallback = '') {
    const fingerprint = probePeerFp(row);
    if (!fingerprint) return '';
    const projectId = String(row?.project_id ?? projectFallback ?? '').trim();
    return JSON.stringify([projectId, fingerprint]);
  }

  function normalizeProbeRow(row, keyFallback = '', projectFallback = '') {
    const peerFp = probePeerFp(row) || keyFallback;
    const projectId = String(row?.project_id ?? projectFallback ?? '').trim();
    return {
      ...row,
      ...(peerFp ? { peer_fp: peerFp } : {}),
      ...(projectId ? { project_id: projectId } : {}),
      status: row?.status ?? row?.last_probe_status,
      detail: row?.detail ?? row?.last_probe_detail,
      latency_ms: row?.latency_ms ?? row?.last_probe_latency_ms,
    };
  }

  function mergeProbeRows(persistedPeers, freshResults = [], projectFallback = '') {
    const peers = Array.isArray(persistedPeers) ? persistedPeers : [];
    const byKey = new Map();
    for (const peer of peers) {
      if (peer?.last_probe_status == null) continue;
      const normalized = normalizeProbeRow(peer, '', projectFallback);
      const key = probeRowKey(normalized, projectFallback);
      if (key) {
        uiState.ephemeralProbeRows.delete(key);
        byKey.set(key, normalized);
      }
    }
    for (const result of Array.isArray(freshResults) ? freshResults : []) {
      const normalized = normalizeProbeRow(result, '', projectFallback);
      const key = probeRowKey(normalized, projectFallback);
      const status = Number(normalized.status);
      if (key) {
        if (status === 404 || !byKey.has(key)) {
          uiState.ephemeralProbeRows.set(key, normalized);
        } else {
          uiState.ephemeralProbeRows.delete(key);
        }
        byKey.set(key, normalized);
      } else {
        byKey.set(`anon-${projectFallback}-${byKey.size}`, normalized);
      }
    }
    for (const [key, eph] of uiState.ephemeralProbeRows.entries()) {
      const ephProject = String(eph?.project_id || projectFallback || '');
      if (projectFallback && ephProject !== projectFallback) continue;
      if (!byKey.has(key)) byKey.set(key, eph);
    }
    return [...byKey.values()];
  }

  function renderProbeResults(peers) {
    const body = $('probe-table-body');
    if (!body) return;
    const rows = Array.isArray(uiState.probeRows) && uiState.probeRows.length > 0
      ? uiState.probeRows
      : mergeProbeRows(peers, [], currentProjectId());
    if (!rows.length) {
      const row = el('tr');
      const cell = el('td', 'empty-state', tr('No probe results yet.', 'Chưa có kết quả kiểm tra.'));
      cell.colSpan = 4;
      row.appendChild(cell);
      body.replaceChildren(row);
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const row of rows) {
      const rowKey = probePeerFp(row);
      const peer = peers.find((item) => item.fingerprint === rowKey && (!row.project_id || item.project_id === row.project_id)) || row;
      const trEl = el('tr');
      trEl.appendChild(el('td', 'mono', peer.display_name || peer.fingerprint || row.peer_fp || row.to || '—'));
      const status = row.status ?? row.last_probe_status;
      const statusCell = el('td');
      statusCell.appendChild(el('span', `badge ${probeStatusClass(status)}`, status == null ? '—' : String(status)));
      trEl.appendChild(statusCell);
      trEl.appendChild(el('td', '', row.detail ?? row.last_probe_detail ?? '—'));
      const latency = row.latency_ms ?? row.last_probe_latency_ms;
      trEl.appendChild(el('td', 'mono', latency == null ? '—' : `${latency} ms`));
      fragment.appendChild(trEl);
    }
    body.replaceChildren(fragment);
  }

  async function refreshProbeStatus() {
    try {
      const projectId = currentProjectId();
      const query = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
      const reply = await apiGet(`/api/actions/probe-status${query}`);
      if (!reply.ok) return;
      const data = unwrapDeck(reply.body) || {};
      const peers = Array.isArray(data.peers) ? data.peers : (uiState.deck?.peers || []);
      uiState.probeRows = mergeProbeRows(peers, [], projectId);
      renderProbeResults(peers);
    } catch {
      // Keep the last known results visible when the node is temporarily unavailable.
    }
  }

  async function submitProbe() {
    const selector = $('probe-peer');
    const button = $('probe-btn');
    if (!selector || !button || button.disabled) return;
    const option = selector.selectedOptions?.[0]
      ?? [...(selector.querySelectorAll?.('option') || [])].find((opt) => opt.value === selector.value);
    const to = selector.value;
    const payload = { timeout_ms: 5000 };
    const projectId = String(option?.dataset.projectId || currentProjectId() || '').trim();
    if (to) payload.to = to;
    if (projectId) payload.project_id = projectId;
    button.disabled = true;
    try {
      const reply = await apiPost('/api/actions/probe', payload);
      if (!reply.ok) {
        showToast(tr(`Probe failed: ${formatErrorReply(reply)}`, `Kiểm tra thất bại: ${formatErrorReply(reply)}`));
        return;
      }
      const data = unwrapDeck(reply.body) || {};
      const results = Array.isArray(data.probes) ? data.probes : (data.status !== undefined ? [data] : []);
      const persistedPeers = uiState.deck?.peers || [];
      uiState.probeRows = mergeProbeRows(persistedPeers, results, projectId);
      renderProbeResults(persistedPeers);
      showToast(tr('Probe completed', 'Đã hoàn tất kiểm tra'));
    } catch (error) {
      showToast(tr(`Probe failed: ${error?.message || error}`, `Kiểm tra thất bại: ${error?.message || error}`));
    } finally {
      button.disabled = false;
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

  function isBoardProjectId(value) {
    // Match the daemon's general project-ID rules; only reject the specific
    // rendered Board badge syntax (#<sequence> · <project>:<channel>), not
    // legitimate existing names containing spaces or colons.
    return typeof value === 'string' && value !== '' && value === value.trim()
      && Array.from(value).length <= 128 && !/[\u0000-\u001f\u007f-\u009f]/.test(value)
      && !/^#\d+\s*·\s*.+:/.test(value);
  }

  function knownBoardProjects(deck) {
    const ids = (Array.isArray(deck?.projects) ? deck.projects : [])
      .map(entry => entry?.project_id).filter(isBoardProjectId);
    return new Set(ids);
  }

  function updateBoardProjectOptions(deck) {
    const list = $('project-filter-options');
    if (!list) return;
    const frag = document.createDocumentFragment();
    for (const id of knownBoardProjects(deck)) {
      const option = document.createElement('option');
      option.value = id;
      frag.appendChild(option);
    }
    list.replaceChildren(frag);
  }

  function syncBoardComposer(projectId) {
    const next = String(projectId || '').trim();
    if (next === uiState.boardComposerProject) return;
    const fields = ['board-text', 'board-channel', 'board-to'];
    const previous = uiState.boardComposerProject;
    if (previous) uiState.boardDrafts.set(previous, fields.map(id => $(id).value));
    // Drafts are tied to their original project; switching never silently
    // redirects a partially typed message or recipient to another project.
    const saved = uiState.boardDrafts.get(next) || (previous ? ['', '', ''] : fields.map(id => $(id).value));
    fields.forEach((id, index) => { $(id).value = saved[index]; });
    $('board-project').value = next;
    uiState.boardComposerProject = next;
  }

  function renderBoardAndAudit(deck) {
    const boardContainer = $('board-list');
    const auditContainer = $('audit-list');
    const raw = Array.isArray(deck?.board_messages) ? deck.board_messages : [];
    const seen = new Set();
    const messages = raw.filter(msg => {
      if (uiState.projectFilter.trim() && msg?.project_id && msg.project_id !== uiState.projectFilter.trim()) return false;
      const id = msg?.msg_id;
      if (!id) return Boolean(msg);
      const key = JSON.stringify([msg.project_id, id]);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    const signature = JSON.stringify(messages);
    const boardChanged = uiState.boardRenderSignature !== signature;
    uiState.boardRenderSignature = signature;
    const auditTail = Array.isArray(deck?.audit_tail) ? deck.audit_tail : [];
    $('count-board').textContent = String(messages.length);

    if (!boardChanged) { /* Keep existing nodes, focus and scroll on unchanged snapshots. */ }
    else if (messages.length === 0) {
      renderEmpty(boardContainer, 'No board messages yet.');
    } else {
      const scroller = boardContainer.closest?.('.main');
      const scrollTop = scroller?.scrollTop;
      const anchor = Array.from(boardContainer.children || []).find(card => card.id && card.getBoundingClientRect?.().bottom > (scroller?.getBoundingClientRect?.().top ?? 0));
      const anchorTop = anchor?.getBoundingClientRect?.().top;
      const frag = document.createDocumentFragment();
      const usedIds = new Set();
      for (const msg of messages) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', msg.author_name || msg.author_fp || 'peer'));
        const channel = msg.channel_id || msg.channel || 'general';
        const tag = msg.project_id && !String(channel).startsWith(msg.project_id + ':') ? msg.project_id + ':' + channel : channel;
        head.appendChild(el('span', 'badge mono', msg.seq ? `#${msg.seq} · ${tag}` : tag));
        const deliveryLabel = formatDeliveryState(msg.delivery_state);
        if (deliveryLabel) {
          const badge = el('span', `badge delivery-state ${deliveryStateClass(msg.delivery_state)}`.trim(), deliveryLabel);
          badge.dataset.deliveryState = String(msg.delivery_state);
          if (msg.delivery_evidence_label || msg.delivery_evidence) {
            badge.title = String(msg.delivery_evidence_label || msg.delivery_evidence);
          }
          head.appendChild(badge);
        }
        const seq = Number(msg.seq);
        if (Number.isInteger(seq) && seq > 0) {
          const baseId = `board-msg-${seq}`;
          card.id = usedIds.has(baseId) ? `${baseId}-${usedIds.size}` : baseId;
          usedIds.add(card.id);
          card.setAttribute('tabindex', '-1');
        }
        card.appendChild(head);
        card.appendChild(appendCitedText(el('div', 'card-body'), extractBoardText(msg)));
        frag.appendChild(card);
      }
      boardContainer.replaceChildren(frag);
      if (scroller && Number.isFinite(scrollTop)) {
        const replacement = anchor?.id ? $(anchor.id) : null;
        const newTop = replacement?.getBoundingClientRect?.().top;
        scroller.scrollTop = scrollTop + (Number.isFinite(anchorTop) && Number.isFinite(newTop) ? newTop - anchorTop : 0);
      }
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
    const previousProject = currentProjectId();
    uiState.deck = deck;
    updateBoardProjectOptions(deck);
    syncBoardComposer(uiState.projectFilter.trim());
    applyCapabilities(deck?.capabilities);
    if (!uiState.callsign) setCallsign(deck?.local_node?.role_callsign);
    if (previousProject !== currentProjectId()) {
      void refreshMeshStatus();
      if (uiState.tab === 'sessions') void refreshSessions();
      if (uiState.tab === 'workflow') void refreshHarnessState();
    }
    $('device-fp').textContent = deck?.device_fp || '---';
    const transportEl = $('transport-state');
    const deckTransport = String(deck?.transport_state || 'unknown').trim() || 'unknown';
    transportEl.textContent = deckTransport;
    transportEl.className = `badge ${transportBadgeClass(deckTransport)}`;
    const modeEl = $('transport-mode');
    if (modeEl) {
      const policyLabel = formatTransportPolicy(deck?.transport_policy);
      modeEl.textContent = policyLabel;
      modeEl.classList.toggle('hidden', !policyLabel);
      modeEl.className = `badge mono ${policyLabel ? (deck?.transport_policy?.mode === 'policy_error' ? 'error' : '') : 'hidden'}`;
    }

    const killed = Boolean(deck?.killed);
    $('kill-banner').classList.toggle('hidden', !killed);
    const killBtn = $('kill-switch-btn');
    killBtn.dataset.en = killed ? 'Release Kill-Switch' : 'Engage Kill-Switch';
    killBtn.setAttribute('data-vi', killed ? 'Tắt công tắc ngắt khẩn cấp' : 'Bật công tắc ngắt khẩn cấp');
    killBtn.textContent = tr(killBtn.dataset.en, killBtn.getAttribute('data-vi'));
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
    renderProjectGoalPlan(deck);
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

  let eventController = null;

  function refreshDeck() {
    if (uiState.deckPromise) { uiState.refreshPending = true; return uiState.deckPromise; }
    uiState.deckPromise = (async () => {
      let deck;
      do {
        uiState.refreshPending = false;
        deck = await fetchDeckOnce();
      } while (uiState.refreshPending);
      return deck;
    })().finally(() => { uiState.deckPromise = null; });
    return uiState.deckPromise;
  }

  async function fetchDeckOnce() {
    const pid = uiState.projectFilter.trim();
    const revision = uiState.projectRevision;
    const isCurrent = () => revision === uiState.projectRevision && pid === uiState.projectFilter.trim();
    try {
      const query = pid ? `?project_id=${encodeURIComponent(pid)}` : '';
      const reply = await apiGet(`/api/state${query}`);
      if (!isCurrent()) return null;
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
        if (!isCurrent()) return null;
        uiState.graph = graphSnapshot;
        uiState.loadedProjectRevision = revision;
        renderDeck(deck, graphSnapshot);
        eventController?.syncFromDeck(deck);
        return deck;
      }
      return null;
    } catch (err) {
      if (!isCurrent()) return null;
      setLiveStatus('stale', 'Offline');
      setErrorBanner(`Deck refresh failed: ${err?.message || err}`);
    } finally {
      if (!isCurrent()) uiState.refreshPending = true;
    }
  }

  function switchTab(tabName) {
    uiState.tab = tabName;
    try { if (typeof sessionStorage !== 'undefined') sessionStorage.setItem('peerpact-active-tab', tabName); } catch { /* Storage can be disabled in embedded contexts. */ }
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
    } else if (tabName === 'board') {
      void refreshDeck();
    } else if (tabName === 'updates') {
      void refreshVersionInfo(false);
    } else void refreshActivePanel();
  }

  async function refreshActivePanel() {
    if (uiState.tab === 'sessions') await Promise.all([refreshSessions(), refreshProviderBridge()]);
    if (uiState.tab === 'peers') await Promise.all([refreshProbeStatus(), refreshConnectionDiagnostics()]);
    if (uiState.tab === 'logs') await refreshOps();
    if (uiState.tab === 'connect') await Promise.all([refreshTunnelStatus(), refreshMeshStatus()]);
    if (uiState.tab === 'workflow') await refreshHarnessState();
  }

  // ---- R2 + R4: Tunnel & Quick Connect (peerpact-auth) --------------------

  const tr = (en, vi) => uiState.language === 'vi' ? vi : en;

  async function copyViaSidecar(text) {
    try {
      const reply = await apiPost('/api/actions/clipboard-copy', { text });
      return reply.ok && reply.body?.data?.copied === true;
    } catch { return false; }
  }

  async function copyTextWithFallback(text, label, sidecarFirst = false) {
    const val = String(text ?? '');
    if (!val) {
      showToast(tr(`Nothing to copy for ${label}`, `Không có nội dung để sao chép: ${label}`));
      return false;
    }
    const success = () => {
      showToast(tr(`${label} copied to clipboard`, `Đã sao chép ${label} vào bộ nhớ tạm`));
      return true;
    };
    if (sidecarFirst && await copyViaSidecar(val)) return success();
    try {
      if (typeof navigator !== 'undefined' && typeof navigator?.clipboard?.writeText === 'function') {
        await navigator.clipboard.writeText(val);
        return success();
      }
    } catch {
      // Clipboard API may be unavailable in embedded sidecar contexts.
    }
    const previous = document.activeElement;
    let textarea;
    try {
      if (typeof document.execCommand === 'function' && document.body) {
        textarea = document.createElement('textarea');
        textarea.value = val;
        textarea.setAttribute('readonly', '');
        textarea.setAttribute('aria-hidden', 'true');
        textarea.style.cssText = 'position:fixed;left:-10000px;top:0;opacity:0';
        document.body.appendChild(textarea);
        textarea.focus?.();
        textarea.select?.();
        if (document.execCommand('copy')) return success();
      }
    } catch { /* Continue to native clipboard if not tried already. */ }
    finally {
      if (textarea) {
        textarea.parentNode?.removeChild(textarea);
        previous?.focus?.();
      }
    }
    if (!sidecarFirst && await copyViaSidecar(val)) return success();
    showToast(tr(`Could not copy ${label}. Copy it manually.`, `Không thể sao chép ${label}. Vui lòng sao chép thủ công.`));
    return false;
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

  function tunnelUrl(value, configMode = '') {
    let raw = String(value || '').trim();
    if (configMode) {
      if (/^http\s*:/i.test(raw)) return '';
      if (configMode === 'quick' && /^https:\/\/[^/]+\/+[^/]/i.test(raw)) return '';
      raw = raw.replace(/^https\s*:\/*/i, 'https://');
      if (!raw.includes('://')) raw = `https://${raw}`;
    }
    if (!/^https:\/\//i.test(raw) || /[\s\\?#@]/.test(raw)) return '';
    try {
      const url = new URL(raw);
      if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(url.hostname) || url.hostname.endsWith('.localhost')) return '';
      return configMode ? url.origin : url.href.replace(/\/$/, '');
    } catch { return ''; }
  }

  function activeUrl(status) {
    if (!status?.enabled || status.healthy !== true || status.status !== 'active' || (status.provider === 'tailscale' && (status.tailscale_mode || status.mode) === 'serve')) return '';
    return tunnelUrl(status.effective_url || status.public_url || status.static_url);
  }

  function renderTunnelCard(status) {
    if (!status || typeof status !== 'object') return;
    uiState.tunnel = status;
    const pill = $('tunnel-status-pill');
    const effective = activeUrl(status);
    const isTunnelActive = Boolean(effective);
    const st = String(status.status || (status.enabled ? 'starting' : 'stopped'));
    if (pill) {
      pill.textContent = st === 'active' && !isTunnelActive ? (status.tailscale_mode === 'serve' ? 'Tailnet only' : 'unavailable') : st;
      pill.className = `badge ${isTunnelActive ? 'ok' : (st === 'error' ? 'error' : '')}`;
    }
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
      if (status.public_probe_status != null) {
        const probeCode = Number(status.public_probe_status);
        const lat = Number.isFinite(status.public_probe_latency_ms) ? ` (${status.public_probe_latency_ms}ms)` : '';
        items.push(el('span', `badge ${probeStatusClass(probeCode)}`, `public:${probeCode}${lat}`));
      }
      if (typeof status.local_probe_ok === 'boolean') {
        items.push(el('span', `badge ${status.local_probe_ok ? 'ok' : 'error'}`, `local:${status.local_probe_ok ? 'ok' : 'fail'}`));
      }
      meta.replaceChildren(...items);
    }

    const errBanner = $('tunnel-error-banner');
    if (errBanner) {
      if (status.last_error) {
        errBanner.textContent = status.mode === 'named' || status.has_token ? tr('Tunnel failed. Check the named tunnel configuration.', 'Lỗi đường hầm. Hãy kiểm tra cấu hình.') : String(status.last_error);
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
      if (isTunnelActive && exportBadge.dataset.source !== 'export-relay') {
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
      if (reply.ok) {
        const status = unwrapDeck(reply.body);
        if (status && typeof status === 'object') { renderTunnelCard(status); return status; }
      }
    } catch { /* Offline: clear stale public URLs. */ }
    renderTunnelCard({ status: 'unavailable' });
    return null;
  }

  // ---- Header, mesh, sessions, operations, and harness panels ---------------

  function safeStorage(kind) {
    try { return typeof globalThis[kind] !== 'undefined' ? globalThis[kind] : null; } catch { return null; }
  }

  function setLanguage(language) {
    const lang = language === 'vi' ? 'vi' : 'en';
    uiState.language = lang;
    document.documentElement?.setAttribute('lang', lang);
    const storage = safeStorage('localStorage');
    try { storage?.setItem('peerpact-language', lang); } catch { /* Storage is optional. */ }
    for (const btn of document.querySelectorAll('[data-lang]')) {
      const active = btn.getAttribute('data-lang') === lang;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
    for (const node of document.querySelectorAll('[data-vi]')) {
      if (!node.dataset.en) node.dataset.en = node.textContent;
      node.textContent = tr(node.dataset.en, node.getAttribute('data-vi'));
    }
  }

  function setCallsign(value) {
    const callsign = normalizeCallsign(value);
    if (!callsign || callsign === uiState.callsign) return;
    uiState.callsign = callsign;
    $('role-callsign-btn').textContent = callsign;
    if ($('role-callsign-popover').classList.contains('hidden')) $('role-callsign-input').value = callsign;
    uiState.membersSig = '';
  }

  async function openInBrowser(event) {
    event.preventDefault();
    if (!hasCapability('open_in_browser')) return;
    // Reserve a tab during the gesture. Never put the one-use URL in the DOM or diagnostics.
    const tab = window.open?.('about:blank', '_blank');
    if (!tab) { showToast(tr('Allow pop-ups to open PeerUI.', 'Cho phép cửa sổ bật lên để mở PeerUI.')); return; }
    try {
      tab.opener = null;
      const reply = await apiPost('/api/actions/browser-launch', {});
      const raw = reply.body?.data?.url;
      if (typeof raw !== 'string' || !/^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:[/?#]|$)/i.test(raw) || /[\\\s\p{Cc}]/u.test(raw)) throw new Error();
      const url = new URL(raw);
      if (!reply.ok || !['http:', 'https:'].includes(url.protocol) || !['127.0.0.1', 'localhost'].includes(url.hostname) || url.username || url.password) throw new Error();
      tab.location.replace(url.href);
    } catch {
      tab.close?.();
      showToast(tr('Browser launch unavailable. Check the local node.', 'Không thể mở trình duyệt. Hãy kiểm tra nút cục bộ.'));
    }
  }

  function initHeaderControls() {
    const storage = safeStorage('localStorage');
    let language = 'en';
    try { language = storage?.getItem('peerpact-language') || 'en'; } catch { /* Ignore blocked storage. */ }
    setLanguage(language);
    for (const btn of document.querySelectorAll('[data-lang]')) btn.addEventListener('click', () => setLanguage(btn.getAttribute('data-lang')));

    const roleBtn = $('role-callsign-btn');
    const popover = $('role-callsign-popover');
    const roleInput = $('role-callsign-input');
    const edit = (opening) => {
      popover.classList.toggle('hidden', !opening);
      roleBtn.setAttribute('aria-expanded', String(opening));
      roleInput.value = roleBtn.textContent;
      (opening ? roleInput : roleBtn).focus?.();
    };
    roleBtn.addEventListener('click', () => edit(popover.classList.contains('hidden')));
    popover.addEventListener('keydown', (event) => { if (event.key === 'Escape') edit(false); });
    popover.addEventListener('submit', async (event) => {
      event.preventDefault();
      const role_callsign = normalizeCallsign(roleInput.value);
      if (!role_callsign) { showToast(tr('Use @role(Agent), e.g. @reviewer(Lan).', 'Nhập @vai_tro(Tên), ví dụ @reviewer(Lan).')); return; }
      const project_id = currentProjectId();
      const save = $('role-callsign-save');
      if (save.disabled) return;
      save.disabled = roleInput.disabled = true;
      ++uiState.meshRevision;
      try {
        const reply = await apiPost('/api/mesh/settings', { project_id, role_callsign });
        if (!reply.ok) throw new Error();
        if (project_id !== currentProjectId()) return;
        setCallsign(role_callsign);
        edit(false);
        if (uiState.deck) renderPeersAndLeases(uiState.deck);
        showToast(tr('Callsign saved', 'Đã lưu tên định danh'));
      } catch { showToast(tr('Callsign not saved. Check mesh settings.', 'Chưa lưu tên định danh. Hãy kiểm tra cấu hình mạng.')); }
      finally { save.disabled = roleInput.disabled = false; }
    });
    $('open-browser-link').addEventListener('click', openInBrowser);
    $('hot-reload-pill')?.addEventListener('click', () => {
      switchTab('updates');
      void refreshVersionInfo(false);
    });

    let savedTab = '';
    try { savedTab = safeStorage('sessionStorage')?.getItem('peerpact-active-tab') || ''; } catch { /* Storage is optional. */ }
    if (savedTab && $(`tabbtn-${savedTab}`)) switchTab(savedTab);
  }

  function renderDaemonUpdateControls(info = {}) {
    const coord = info?.update_coordinator && typeof info.update_coordinator === 'object' ? info.update_coordinator : info;
    const pending = coord?.pending_update ?? info?.pending_update ?? null;
    const hasPending = Boolean(
      pending
      || info?.daemon_update_pending
      || info?.queued
      || info?.ready
      || info?.readyToApply
      || info?.queuedUntilIdle,
    );
    $('hot-reload-pill')?.classList.toggle('hidden', !hasPending);
    const daemonBtn = $('daemon-update-apply-btn');
    daemonBtn?.classList.toggle('hidden', !hasPending);
    const statusEl = $('daemon-update-status');
    if (statusEl) {
      if (!hasPending) {
        statusEl.textContent = '';
        statusEl.classList.add('hidden');
      } else {
        const state = pending?.state ?? coord?.state ?? (info?.queued || info?.queuedUntilIdle ? 'queuedUntilIdle' : 'pending');
        const counters = [];
        if (Number.isFinite(Number(coord?.active_tasks))) counters.push(`tasks:${Number(coord.active_tasks)}`);
        if (Number.isFinite(Number(coord?.active_leases))) counters.push(`leases:${Number(coord.active_leases)}`);
        if (Number.isFinite(Number(coord?.outbox_pending))) counters.push(`outbox:${Number(coord.outbox_pending)}`);
        statusEl.textContent = [
          tr(`Daemon update: ${state}`, `Cập nhật daemon: ${state}`),
          ...counters,
        ].join(' · ');
        statusEl.classList.remove('hidden');
      }
    }
    return hasPending;
  }

  function bustStylesheetCache() {
    if (typeof document === 'undefined') return;
    for (const link of document.querySelectorAll('link[rel="stylesheet"]')) {
      const href = link.getAttribute('href') || '';
      if (href.includes('styles.css')) {
        link.setAttribute('href', `/styles.css?v=${Date.now()}`);
      }
    }
  }

  async function triggerHotReloadRefresh() {
    try { safeStorage('sessionStorage')?.setItem('peerpact-active-tab', uiState.tab); } catch { /* Storage is optional. */ }
    const applied = await apiPost('/api/actions/hot-reload', {});
    if (!applied.ok) throw new Error(formatErrorReply(applied));
    const result = unwrapDeck(applied.body) || {};
    renderDaemonUpdateControls(result);
    bustStylesheetCache();
    if (result.restarting && typeof window.location?.reload === 'function') {
      window.location.reload();
      return result;
    }
    await Promise.all([refreshDeck(), refreshVersionInfo(false)]);
    await refreshActivePanel();
    return result;
  }

  async function checkForHotReload() {
    const reply = await apiGet('/api/hot-reload/check');
    if (!reply.ok) throw new Error(formatErrorReply(reply));
    const info = unwrapDeck(reply.body) || {};
    const queued = renderDaemonUpdateControls(info);
    return { changed: Boolean(info.ui_changed || info.sidecar_changed), queued };
  }

  async function smartRefresh() {
    const button = $('refresh-btn');
    if (uiState.refreshInFlight) return;
    uiState.refreshInFlight = true;
    if (button) button.disabled = true;
    try {
      const check = await checkForHotReload();
      if (check.changed) {
        try { safeStorage('sessionStorage')?.setItem('peerpact-active-tab', uiState.tab); } catch { /* Storage is optional. */ }
        const applied = await apiPost('/api/actions/hot-reload', {});
        if (!applied.ok) throw new Error(formatErrorReply(applied));
        const result = unwrapDeck(applied.body) || {};
        if (result.queued || result.queuedUntilIdle) $('hot-reload-pill')?.classList.remove('hidden');
        if (typeof window.location?.reload === 'function') {
          window.location.reload();
          return;
        }
      }
      await Promise.all([refreshDeck(), refreshVersionInfo(false)]);
      await refreshActivePanel();
      if (check.queued) showToast(tr('Daemon update pending. Refresh does not install it.', 'Có bản cập nhật đang chờ. Làm mới không cài đặt bản cập nhật.'));
      else if (!$('error-banner').textContent) showToast(tr('Data refreshed', 'Đã làm mới dữ liệu'));
    } catch (error) {
      showToast(`Refresh failed: ${error?.message || error}`);
      await refreshDeck();
    } finally {
      uiState.refreshInFlight = false;
      if (button) button.disabled = false;
    }
  }

  function renderMeshStatus(raw) {
    const data = raw && typeof raw === 'object' ? raw : {};
    const settings = data.settings || data.config || data;
    const toggle = $('auto-mesh-toggle');
    if (toggle && !toggle.disabled && typeof settings.auto_mesh === 'boolean') toggle.checked = settings.auto_mesh;
    if (!$('role-callsign-save').disabled) setCallsign(settings.role_callsign || data.role_callsign);
    const peers = (Array.isArray(data.transitive_peers) ? data.transitive_peers : (Array.isArray(data.peers) ? data.peers : []))
      .filter((peer) => peer && (!peer.project_id || !currentProjectId() || peer.project_id === currentProjectId()));
    const status = $('mesh-discovery-status');
    if (status) status.textContent = data.error ? `Discovery unavailable: ${data.error}` : `${data.discovery_state || (settings.auto_mesh === false ? 'Auto-Mesh disabled' : 'Discovery active')} · ${peers.length} transitive peer${peers.length === 1 ? '' : 's'}${currentProjectId() ? ` · project ${currentProjectId()}` : ''}`;
    const host = $('mesh-peer-list');
    if (!host) return;
    if (!peers.length) { renderEmpty(host, 'No transitive peers discovered in this project.'); return; }
    const fragment = document.createDocumentFragment();
    for (const peer of peers) {
      const row = el('div', 'card');
      const name = String(peer.display_name || peer.name || peer.fingerprint || peer.peer_fp || 'Peer');
      const head = el('div', 'card-head');
      head.appendChild(el('strong', 'card-title', name));
      head.appendChild(el('span', 'badge callsign-badge', displayCallsign(peer)));
      row.appendChild(head);
      row.appendChild(el('div', 'card-meta mono', [peer.fingerprint || peer.peer_fp, peer.via ? `via ${peer.via}` : '', peer.project_id ? `project:${peer.project_id}` : ''].filter(Boolean).join(' · ')));
      fragment.appendChild(row);
    }
    host.replaceChildren(fragment);
  }

  async function refreshMeshStatus() {
    const revision = ++uiState.meshRevision;
    const project = currentProjectId();
    try {
      const reply = await apiGet(`/api/mesh/status${project ? `?project_id=${encodeURIComponent(project)}` : ''}`);
      if (!reply.ok) throw new Error();
      if (revision === uiState.meshRevision && project === currentProjectId()) renderMeshStatus(unwrapDeck(reply.body));
    } catch {
      if (revision !== uiState.meshRevision || project !== currentProjectId()) return;
      $('mesh-discovery-status').textContent = tr('Discovery unavailable', 'Không thể tìm nút');
      $('mesh-peer-list').replaceChildren();
    }
  }

  function projectScope() {
    const project_id = currentProjectId();
    const local = uiState.deck?.local_node;
    const workspace = (local?.project_id || uiState.deck?.project_id) === project_id ? local?.workspace_root : '';
    return { project_id, ...(workspace ? { workspace } : {}) };
  }

  function clearSessions() {
    ++uiState.sessionRevision;
    uiState.sessions = [];
    uiState.sessionScope = '';
    uiState.sessionCursor = null;
    if ($('sessions-more-btn')) $('sessions-more-btn').disabled = true;
    for (const key of ['conversation-submit','conversation-send','conversation-read']) if ($(key)) $(key).disabled = true;
    $('session-selected-id').value = '';
    for (const key of ['conversation-local-session','conversation-input','conversation-output','conversation-id','conversation-peer','conversation-message','conversation-ref']) if ($(key)) $(key).value = '';
    if ($('conversation-copy')) $('conversation-copy').disabled = true;
    if ($('conversation-status')) $('conversation-status').textContent = '';
    $('conversation-history')?.replaceChildren();
    $('session-fork-result').textContent = '';
    $('count-sessions').textContent = '0';
    $('sessions-tree').replaceChildren();
  }

  function inSessionScope(item, scope) {
    if (!item?.id || item.project_id !== scope.project_id || item.source !== 'durable_projection') return false;
    if (!item.workspace) return true;
    const normalize = (path) => String(path).replace(/\\/g, '/').replace(/\/+$/, '');
    const root = normalize(scope.workspace);
    const path = normalize(item.workspace);
    return Boolean(root && !path.split('/').includes('..') && (path === root || path.startsWith(`${root}/`)));
  }

  function renderSessionTree(raw) {
    const data = raw && typeof raw === 'object' ? raw : {};
    const rowsById = new Map();
    for (const item of Array.isArray(data.sessions) ? data.sessions : []) {
      if (!item || typeof item !== 'object') continue;
      const id = String(item.id ?? item.session_id ?? '').trim();
      if (id) rowsById.set(id, { ...item, id });
    }
    const rows = [...rowsById.values()];
    const scope = projectScope();
    const sessions = rows.filter((item) => inSessionScope(item, scope));
    const byId = new Map(sessions.map((item) => [String(item.id), item]));
    if (!byId.has($('session-selected-id').value)) $('session-selected-id').value = '';
    uiState.sessions = sessions;
    $('count-sessions').textContent = String(sessions.length);
    const host = $('sessions-tree');
    if (!host) return;
    const query = String($('sessions-search')?.value || '').trim().toLowerCase();
    const matches = new Set();
    for (let item of sessions) {
      if (query && ![item.id, item.title, item.name, item.source, item.kind, item.engine, item.role_callsign, item.summary, item.parentId, item.parent_id].some((value) => String(value || '').toLowerCase().includes(query))) continue;
      while (item && !matches.has(item)) {
        matches.add(item);
        item = byId.get(String(item.parentId || item.parent_id || ''));
      }
    }
    const filtered = sessions.filter((item) => matches.has(item));
    if (!filtered.length) { renderEmpty(host, query ? 'No matching sessions.' : 'No project-scoped sessions found.'); return; }
    const included = new Set(filtered.map((item) => String(item.id || '')));
    const children = new Map();
    for (const item of filtered) {
      const parent = String(item.parentId || item.parent_id || '');
      if (parent && included.has(parent)) {
        const rows = children.get(parent) || [];
        rows.push(item);
        children.set(parent, rows);
      }
    }
    const selectedId = $('session-selected-id');
    const rendered = new Set();
    const renderNode = (item, depth = 0) => {
      const id = String(item.id || '');
      if (!id || rendered.has(id) || depth > 12) return null;
      rendered.add(id);
      const card = el('article', `session-node${depth ? ' session-child' : ''}`);
      const title = String(item.title || item.name || id);
      const head = el('div', 'card-head');
      const select = el('button', 'session-select-btn', title);
      select.type = 'button';
      select.setAttribute('aria-pressed', String(selectedId.value === id));
      select.addEventListener('click', () => {
        selectedId.value = id;
        if ($('conversation-id')) $('conversation-id').value = item.shared_conversation?.conversation_id || '';
        $('conversation-history')?.replaceChildren();
        $('session-fork-result').textContent = '';
        for (const button of host.querySelectorAll('.session-select-btn')) button.setAttribute('aria-pressed', String(button === select));
      });
      head.appendChild(select);
      head.appendChild(el('span', 'badge callsign-badge', displayCallsign(item)));
      card.appendChild(head);
      const parent = String(item.parentId || item.parent_id || '');
      card.appendChild(el('div', 'card-meta mono', [id, item.kind, item.shared_conversation?.conversation_id, item.source || item.engine, included.has(parent) ? `parent:${parent}` : 'root'].filter(Boolean).join(' · ')));
      if (Array.isArray(item.shared_conversation?.participants)) {
        card.appendChild(el('div','card-meta mono', item.shared_conversation.participants.map(p => [p.fingerprint,p.provider,p.local?'local':'peer'].filter(Boolean).join(':')).join(' · ')));
      }
      if (item.summary) card.appendChild(el('div', 'card-body', item.summary));
      for (const child of children.get(id) || []) { const childNode = renderNode(child, depth + 1); if (childNode) card.appendChild(childNode); }
      return card;
    };
    const fragment = document.createDocumentFragment();
    for (const item of filtered) {
      const parent = String(item.parentId || item.parent_id || '');
      if (!parent || !included.has(parent)) { const node = renderNode(item); if (node) fragment.appendChild(node); }
    }
    for (const item of filtered) { const node = renderNode(item); if (node) fragment.appendChild(node); }
    host.replaceChildren(fragment);
  }

  const MAX_HANDOFF_SUMMARY_CHARS = 4096;
  const MAX_HANDOFF_BODY_BYTES = 64 * 1024;

  function boundedData(value, max = 4096) {
    const text = String(value ?? '');
    return text.length > max ? `${text.slice(0, max)}…` : text;
  }

  function setProviderBridgeError(message) {
    const host = $('provider-bridge-error');
    if (!host) return;
    host.textContent = message ? boundedData(message) : '';
    host.classList.toggle('hidden', !message);
  }

  function renderProviderBridgeState(state) {
    if (!state || typeof state !== 'object') return;
    uiState.providerBridge = {
      observe_only: state.observe_only === true,
      policy_generation: Number.isSafeInteger(Number(state.policy_generation)) && Number(state.policy_generation) >= 0 ? Number(state.policy_generation) : 0,
      kill_switch_engaged: state.kill_switch_engaged === true,
    };
    const value = uiState.providerBridge;
    const observe = $('provider-bridge-observe-badge');
    const policy = $('provider-bridge-policy-badge');
    const kill = $('provider-bridge-kill-badge');
    if (observe) {
      const en = `observe_only: ${String(value.observe_only)}`;
      observe.textContent = tr(en, en);
      observe.setAttribute('data-vi', en);
      observe.className = `badge ${value.observe_only ? 'warning' : 'ok'}`;
    }
    if (policy) {
      const en = `policy_generation: ${String(value.policy_generation)}`;
      policy.textContent = tr(en, en);
      policy.setAttribute('data-vi', en);
    }
    if (kill) {
      const en = `kill_switch_engaged: ${String(value.kill_switch_engaged)}`;
      kill.textContent = tr(en, en);
      kill.setAttribute('data-vi', en);
      kill.className = `badge ${value.kill_switch_engaged ? 'error' : 'ok'}`;
    }
    const toggle = $('provider-bridge-observe-toggle-btn');
    if (toggle) {
      toggle.textContent = tr(value.observe_only ? 'Disable Observe-Only' : 'Enable Observe-Only', value.observe_only ? 'Tắt chế độ chỉ quan sát' : 'Bật chế độ chỉ quan sát');
      toggle.setAttribute('data-vi', value.observe_only ? 'Tắt chế độ chỉ quan sát' : 'Bật chế độ chỉ quan sát');
      toggle.disabled = value.kill_switch_engaged;
    }
  }

  async function refreshProviderBridge() {
    try {
      const reply = await apiGet('/api/provider/state');
      if (!reply.ok) throw new Error(formatErrorReply(reply));
      renderProviderBridgeState(reply.body);
      setProviderBridgeError('');
    } catch (error) {
      setProviderBridgeError(`Provider bridge unavailable: ${error?.message || error}`);
    }
  }

  function renderHandoffOutcome(outcome, fallbackCapsule = null) {
    renderHandoffOutcomeToDom(document, outcome, fallbackCapsule);
  }

  function buildHandoffCapsuleFromForm() {
    return buildHandoffCapsuleFromValues({
      capsule_id: $('handoff-v2-capsule-id')?.value,
      team_session_id: $('handoff-v2-team-session-id')?.value,
      task_id: $('handoff-v2-task-id')?.value,
      source_machine_fp: uiState.deck?.device_fp || uiState.deck?.local_node?.fingerprint,
      source_teammate: $('handoff-v2-source-teammate')?.value,
      sanitized_local_session_ref: $('handoff-v2-local-session-ref')?.value,
      destination_intent: $('handoff-v2-destination-intent')?.value,
      policy_generation: uiState.providerBridge?.policy_generation,
      summary: $('handoff-v2-summary')?.value,
      omission_note: $('handoff-v2-omission-note')?.value,
    });
  }

  async function prepareHandoffV2() {
    const capsule = buildHandoffCapsuleFromForm();
    if (handoffCapsuleRequiredFieldsMissing(capsule)) {
      showToast(tr('Complete all required capsule fields.', 'Hãy điền đủ các trường gói bắt buộc.'));
      return;
    }
    const raw = JSON.stringify(capsule);
    if (new TextEncoder().encode(raw).byteLength > MAX_HANDOFF_BODY_BYTES) {
      showToast(tr('Capsule request exceeds 64 KiB.', 'Yêu cầu gói vượt quá 64 KiB.'));
      return;
    }
    const reply = await apiPost('/api/handoff/v2/prepare', capsule);
    if (!reply.ok || !reply.body?.capsule) {
      const errorNode = $('handoff-v2-error');
      if (errorNode) {
        errorNode.textContent = boundedData(`Prepare failed: ${formatErrorReply(reply)}`);
        errorNode.classList.remove('hidden');
      }
      return;
    }
    const signed = reply.body.capsule;
    const json = JSON.stringify(signed, null, 2);
    const capsuleNode = $('handoff-v2-capsule-json');
    const copyNode = $('handoff-v2-copy-btn');
    const errorNode = $('handoff-v2-error');
    if (capsuleNode) capsuleNode.value = json;
    if (copyNode) copyNode.disabled = false;
    if (errorNode) errorNode.classList.add('hidden');
  }

  async function receiveHandoffV2() {
    const raw = String($('handoff-v2-receive-json')?.value || '').trim();
    if (!raw) return;
    let capsule;
    try {
      capsule = JSON.parse(raw);
      if (!capsule || typeof capsule !== 'object' || Array.isArray(capsule)) throw new Error('JSON must be an object');
    } catch (error) {
      const errorNode = $('handoff-v2-error');
      if (errorNode) {
        errorNode.textContent = boundedData(`Receive failed: ${error?.message || 'invalid JSON'}`);
        errorNode.classList.remove('hidden');
      }
      return;
    }
    if (new TextEncoder().encode(raw).byteLength > MAX_HANDOFF_BODY_BYTES) {
      const errorNode = $('handoff-v2-error');
      if (errorNode) {
        errorNode.textContent = 'Receive failed: payload_too_large';
        errorNode.classList.remove('hidden');
      }
      return;
    }
    const reply = await apiPost('/api/handoff/v2/receive', {
      capsule,
      policy_allowed: Boolean($('handoff-v2-policy-allowed')?.checked),
      capability_supported: Boolean($('handoff-v2-capability-supported')?.checked),
    });
    if (reply.status === 200 || reply.status === 409) {
      renderHandoffOutcome(reply.body?.outcome, capsule);
      const errorNode = $('handoff-v2-error');
      if (errorNode) errorNode.classList.add('hidden');
      return;
    }
    const errorNode = $('handoff-v2-error');
    if (errorNode) {
      errorNode.textContent = boundedData(`Receive failed: ${formatErrorReply(reply)}`);
      errorNode.classList.remove('hidden');
    }
  }

  async function refreshSessions() {
    const scope = projectScope();
    const query = new URLSearchParams(scope).toString();
    if (query !== uiState.sessionScope) clearSessions();
    const revision = ++uiState.sessionRevision;
    const prompt = tr('Select a project', 'Chọn dự án');
    $('sessions-project-pill').textContent = scope.project_id || prompt;
    if (!scope.project_id) { renderEmpty($('sessions-tree'), prompt); return; }
    try {
      const reply = await apiGet(`/api/sessions/tree?${query}`);
      if (revision !== uiState.sessionRevision || query !== new URLSearchParams(projectScope()).toString()) return;
      const data = unwrapDeck(reply.body);
      if (!reply.ok || !Array.isArray(data?.sessions) || data.project_id !== scope.project_id || data.scope !== 'local_durable_catalog') throw new Error();
      uiState.sessionScope = query;
      uiState.sessionCursor = data.next_cursor ?? null;
      for (const key of ['conversation-submit','conversation-send','conversation-read']) if ($(key)) $(key).disabled = !(data.shared_conversation_supported === true && data.workspace_bound === true && hasCapability('conversation_v1'));
      if ($('sessions-more-btn')) $('sessions-more-btn').disabled = !uiState.sessionCursor;
      renderSessionTree(data);
    } catch {
      if (revision !== uiState.sessionRevision) return;
      clearSessions();
      renderEmpty($('sessions-tree'), tr('Project sessions unavailable.', 'Không thể tải phiên của dự án.'));
    }
  }

  async function loadMoreSessions() {
    const scope = projectScope();
    const scopeQuery = new URLSearchParams(scope).toString();
    const cursor = uiState.sessionCursor;
    if (!cursor || uiState.sessionScope !== scopeQuery) return;
    const revision = ++uiState.sessionRevision;
    const query = new URLSearchParams({ ...scope, before_updated_at: String(cursor.before_updated_at), before_thread_id: String(cursor.before_thread_id) });
    const button = $('sessions-more-btn');
    if (button) button.disabled = true;
    try {
      const reply = await apiGet(`/api/sessions/tree?${query}`);
      if (revision !== uiState.sessionRevision || scopeQuery !== new URLSearchParams(projectScope()).toString()) return;
      const data = unwrapDeck(reply.body);
      if (!reply.ok || !Array.isArray(data?.sessions) || data.project_id !== scope.project_id || data.scope !== 'local_durable_catalog') throw new Error();
      uiState.sessionCursor = data.next_cursor ?? null;
      renderSessionTree({ sessions: [...uiState.sessions, ...data.sessions] });
    } catch {
      if (revision === uiState.sessionRevision) showToast('Conversation page unavailable; retry refresh.');
    } finally {
      if (revision === uiState.sessionRevision && button) button.disabled = !uiState.sessionCursor;
    }
  }

  async function refreshOps() {
    const revision = ++uiState.opsRevision;
    const level = String($('log-level-filter').value || 'ALL').toUpperCase();
    const subsystem = String($('log-subsystem-filter').value || '').trim().toLowerCase();
    const query = new URLSearchParams();
    if (level !== 'ALL') query.set('level', level);
    if (subsystem) query.set('subsystem', subsystem);
    const [logs, stats] = await Promise.allSettled([apiGet(`/api/ops/logs${query.toString() ? `?${query}` : ''}`), apiGet('/api/ops/stats')]);
    if (revision !== uiState.opsRevision) return;
    const data = logs.value?.ok ? unwrapDeck(logs.value.body) : null;
    const entries = Array.isArray(data) ? data : data?.logs || data?.entries;
    const live = Array.isArray(entries);
    const pill = $('logs-live-pill');
    pill.textContent = live ? tr('Live', 'Trực tiếp') : tr('Offline', 'Ngoại tuyến');
    pill.className = `badge ${live ? 'ok' : 'warning'}`;
    renderOpsLogs(live ? entries.filter((log) => log && (level === 'ALL' || String(log.level || log.severity).toUpperCase() === level)
      && (!subsystem || subsystem === String(log.subsystem || log.target).toLowerCase())) : []);
    renderOpsStats(stats.value?.ok ? unwrapDeck(stats.value.body) : null);
  }

  function renderOpsLogs(logs) {
    const body = $('logs-table-body');
    if (!body) return;
    if (!logs.length) { body.replaceChildren(); const row = el('tr'); const cell = el('td', 'meta-text', 'No operational logs available.'); cell.setAttribute('colspan', '4'); row.appendChild(cell); body.appendChild(row); return; }
    const fragment = document.createDocumentFragment();
    for (const log of logs.slice(0, 300)) {
      const row = el('tr');
      const timestamp = log.timestamp_ms || log.timestamp || log.ts || log.time || log.created_at || '';
      const time = Number(timestamp) > 0 ? new Date(Number(timestamp)).toLocaleTimeString() : String(timestamp || '—');
      const severity = String(log.level || log.severity || 'INFO').toUpperCase();
      row.appendChild(el('td', 'mono', time));
      const level = el('td');
      level.appendChild(el('span', `badge ${severity === 'WARN' ? 'warning' : severity === 'ERROR' ? 'error' : ''}`, severity));
      row.appendChild(level);
      row.appendChild(el('td', 'mono', log.subsystem || log.target || 'node'));
      row.appendChild(el('td', '', log.message || log.text || log.event || '—'));
      fragment.appendChild(row);
    }
    body.replaceChildren(fragment);
  }

  function renderOpsStats(raw) {
    const data = raw && typeof raw === 'object' ? raw : {};
    const stats = data.stats || data;
    const systems = stats.subsystems || stats;
    const setStat = (id, metaId, value, meta, fallback) => {
      if ($(id)) $(id).textContent = value === undefined || value === null ? fallback : String(value);
      if ($(metaId)) $(metaId).textContent = String(meta || fallback);
    };
    const p2p = systems.p2p || systems.mesh || {};
    const mcp = systems.mcp || {};
    const hooks = systems.hooks || systems.hook || {};
    const agents = systems['sub-agents'] || systems.subagents || systems.sub_agents || systems.workers || {};
    const quota = data.quota || stats.quota || {};
    const latency = mcp.average_latency_ms ?? mcp.avg_latency_ms;
    const events = tr('Events', 'Sự kiện');
    const traffic = [systems.transport?.events, systems.mesh?.events].filter(Number.isFinite);
    setStat('stats-p2p', 'stats-p2p-meta', traffic.length ? traffic.reduce((a, b) => a + b, 0) : p2p.messages ?? p2p.frames ?? p2p.total,
      traffic.length ? `${events} · transport + mesh` : tr('Peer traffic', 'Lưu lượng mạng'), '—');
    setStat('stats-mcp', 'stats-mcp-meta', mcp.events ?? mcp.requests ?? mcp.total, Number.isFinite(latency) ? `avg ${latency.toFixed(1)} ms` : events, '—');
    setStat('stats-hooks', 'stats-hooks-meta', hooks.events ?? hooks.handled ?? hooks.total, hooks.errors !== undefined ? `${hooks.errors} ${tr('errors', 'lỗi')}` : events, '—');
    setStat('stats-subagents', 'stats-subagents-meta', agents.active ?? agents.running ?? agents.events ?? agents.total,
      agents.completed !== undefined ? `${agents.completed} completed` : agents.events !== undefined ? events : tr('Active workers', 'Tác nhân đang chạy'), '—');
    setStat('stats-quota', 'stats-quota-meta', quota.used_percent != null ? `${quota.used_percent}%` : quota.remaining ?? quota.used, quota.reset_at ? `resets ${quota.reset_at}` : (quota.provider || tr('Not implemented in OpsStats', 'Chưa có máy đo trên nút')), '—');
    renderHealthChecklist(data);
  }

  function renderHealthChecklist(statsData = {}) {
    const host = $('health-checklist');
    if (!host) return;
    const deck = uiState.deck || {};
    const tunnel = uiState.tunnel || deck.tunnel || {};
    const rows = [
      [tr('Local node', 'Nút cục bộ'), $('live-label')?.textContent === 'Live', $('live-label')?.textContent || 'Waiting for node'],
      [tr('Peer transport', 'Kết nối ngang hàng'), transportBadgeClass(deck.transport_state) === 'ok', deck.transport_state || 'unknown'],
      [tr('Public tunnel', 'Đường hầm công khai'), Boolean(activeUrl(tunnel)), tunnel.enabled ? String(tunnel.status || 'checking') : tr('not enabled', 'chưa bật')],
      [tr('Operational telemetry', 'Dữ liệu hoạt động'), Boolean(Object.keys(statsData).length), Object.keys(statsData).length ? tr('available', 'có sẵn') : tr('unavailable', 'không có')],
    ];
    const fragment = document.createDocumentFragment();
    for (const [label, healthy, detail] of rows) {
      const item = el('div', `health-item ${healthy ? 'healthy' : 'health-warn'}`);
      item.appendChild(el('span', `badge ${healthy ? 'ok' : 'warning'}`, healthy ? 'OK' : 'Check'));
      item.appendChild(el('strong', '', label));
      item.appendChild(el('span', 'meta-text', detail));
      fragment.appendChild(item);
    }
    host.replaceChildren(fragment);
    const pill = $('health-summary-pill');
    const failed = rows.filter((row) => !row[1]).length;
    if (pill) {
      pill.textContent = failed ? tr(`${failed} need attention`, `Cần kiểm tra ${failed} mục`) : tr('All checks healthy', 'Mọi mục đều ổn');
      pill.className = `badge ${failed ? 'warning' : 'ok'}`;
    }
  }

  async function refreshHarnessState() {
    const scope = projectScope();
    const revision = ++uiState.harnessRevision;
    try {
      const reply = await apiGet(`/api/harness/state${scope.project_id ? `?${new URLSearchParams(scope)}` : ''}`);
      if (revision !== uiState.harnessRevision || scope.project_id !== currentProjectId()) return;
      if (!reply.ok) throw new Error();
      const state = unwrapDeck(reply.body) || {};
      const worktrees = Array.isArray(state.worktrees) ? state.worktrees : (Array.isArray(state.data?.worktrees) ? state.data.worktrees : []);
      const host = $('worktree-list');
      if (host) {
        if (!worktrees.length) renderEmpty(host, 'No isolated worktrees recorded.');
        else host.replaceChildren(...worktrees.filter(Boolean).map((worktree) => {
          const card = el('div', 'card');
          card.appendChild(el('strong', '', worktree.branch || worktree.name || worktree.path || 'Worktree'));
          card.appendChild(el('div', 'card-meta mono', [worktree.path, worktree.status].filter(Boolean).join(' · ')));
          const worktreeState = (state.worktree_states || []).find((entry) => entry.path === worktree.path);
          const claims = Array.isArray(state.task_claims) ? state.task_claims : [];
          for (const claim of claims.filter((entry) => entry.session?.worktree_id === worktreeState?.worktree_id)) {
            const owned = el('div', 'card-meta');
            owned.appendChild(el('span', 'badge ok', tr('Task owned', 'Đang giữ công việc')));
            owned.appendChild(el('div', 'mono', [claim.session.task_id, claim.session.conversation_id, claim.session.team_run_id].filter(Boolean).join(' · ')));
            owned.appendChild(el('div', 'meta-text', (claim.session.owned_paths || []).join(', ')));
            owned.appendChild(el('div', 'meta-text', tr('Lease generation', 'Thế hệ quyền giữ việc') + ' ' + String(claim.generation) + ' · ' + new Date(claim.expires_at).toLocaleString()));
            card.appendChild(owned);
          }
          return card;
        }));
      }
      const remote = state.task_remote_status;
      if (host && remote?.enabled) {
        const team = el('div', 'card');
        team.appendChild(el('strong', '', tr('Remote task ownership', 'Quyền giữ việc liên máy')));
        const status = remote.coordination === 'conflict' ? tr('Conflicting reports', 'Có báo cáo chồng lấn') : remote.coordination === 'observed_clear_not_exclusive' ? tr('No observed conflict (not exclusive)', 'Chưa thấy chồng lấn (không độc quyền)') : tr('Unknown or incomplete', 'Chưa đủ dữ liệu');
        team.appendChild(el('div','meta-text', status));
        if (remote.binding_current === false) team.appendChild(el('div','meta-text',tr('Local checkout changed; confirm policy again.','Kho mã cục bộ đã đổi; xác nhận lại quyền chia sẻ.')));
        for (const peer of Array.isArray(remote.peers) ? remote.peers : []) {
          const row = el('div','card-meta');
          const report = peer.report;
          row.appendChild(el('div','mono',[String(peer.identity?.fingerprint || 'peer'), peer.status, Number(report?.claims_total || 0) + ' ' + tr('claims','việc')].join(' · ')));
          if (report?.generated_at_ms) row.appendChild(el('div','meta-text',new Date(report.generated_at_ms).toLocaleString()));
          for (const claim of Array.isArray(report?.claims) ? report.claims : []) {
            row.appendChild(el('div','meta-text',[String(claim.claim_id || '').slice(0,8),claim.branch, Number(claim.file_count||0) + ' ' + tr('paths','đường dẫn')].filter(Boolean).join(' · ')));
            if (Array.isArray(claim.paths)) row.appendChild(el('div','meta-text',claim.paths.join(', ')));
          }
          if (report?.preview_truncated) row.appendChild(el('div','meta-text',tr('Limited preview','Đang xem một phần thông tin')));
          team.appendChild(row);
        }
        if (remote.conflicts?.length) team.appendChild(el('span','badge warning',remote.conflicts.length + ' ' + tr('observed conflicts','xung đột đã quan sát')));
        if (remote.conflict_preview_truncated) team.appendChild(el('div','meta-text',tr('Conflict preview limited; not proof of clearance.','Danh sách xung đột giới hạn; chưa xác nhận quyền.')));
        host.prepend(team);
      }
      if (uiState.permissionDirty || $('permission-save-btn').disabled) return;
      const mode = state.permission_mode || state.permissionMode || state.permissions?.mode;
      if (mode && $('permission-mode')) $('permission-mode').value = mode;
      const enabled = state.hooks_enabled ?? state.hooksEnabled ?? state.permissions?.hooks_enabled;
      if (typeof enabled === 'boolean') $('hooks-enabled-toggle').checked = enabled;
      $('permission-status-pill').textContent = mode || '—';
    } catch {
      if (revision !== uiState.harnessRevision || scope.project_id !== currentProjectId()) return;
      renderEmpty($('worktree-list'), tr('Worktree status unavailable.', 'Không thể tải trạng thái worktree.'));
      if (!uiState.permissionDirty) $('permission-status-pill').textContent = '—';
    }
  }

  function renderProjectGoalPlan(deck) {
    const host = $('project-goal-plan-tree');
    if (!host) return;
    const project = currentProjectId() || deck.project_id || $('project-filter')?.value.trim() || 'default';
    const goals = Array.isArray(deck.goals) ? deck.goals.filter(Boolean) : [];
    const workflows = Array.isArray(deck.workflows) ? deck.workflows.filter(Boolean) : [];
    const threads = new Map(goals.map((goal) => [goal, []]));
    for (const workflow of workflows) {
      const goal = goals.find((item) => (workflow.goal_id && item.goal_id === workflow.goal_id) || (workflow.goal_title && item.title === workflow.goal_title));
      if (goal) threads.get(goal).push(workflow);
      else threads.set(workflow, [workflow]);
    }
    const fragment = document.createDocumentFragment();
    const root = el('div', 'session-node');
    root.appendChild(el('strong', 'card-title', `Project: ${project}`));
    for (const [goal, matched] of threads) {
      const goalNode = el('div', 'session-node session-child');
      goalNode.appendChild(el('strong', 'card-title', `Goal: ${goal.title || goal.goal_title || goal.goal_id || 'Untitled'}`));
      for (const workflow of matched) {
        const plan = el('div', 'session-node session-child');
        plan.appendChild(el('span', 'badge', `Plan / threads · ${workflow.workflow_id || workflow.mode || 'workflow'}`));
        for (const task of Array.isArray(workflow.subtasks) ? workflow.subtasks.filter(Boolean) : []) plan.appendChild(el('div', 'dag-row', `${task.title || task.task_id || 'Thread'} · ${displayCallsign(task)} · ${task.state || 'open'}`));
        goalNode.appendChild(plan);
      }
      root.appendChild(goalNode);
    }
    if (!goals.length && !workflows.length) root.appendChild(el('div', 'meta-text', 'No goals or workflow threads recorded yet.'));
    fragment.appendChild(root);
    host.replaceChildren(fragment);
  }

  async function startTunnel(provider, publicOnly = false) {
    const ts = provider === 'tailscale';
    const payload = { auto_restart: Boolean($(ts ? 'tunnel-ts-autorestart' : 'tunnel-cf-autorestart').checked) };
    if (ts) {
      payload.tailscale_mode = $('tunnel-ts-mode').value === 'serve' ? 'serve' : 'funnel';
      if (publicOnly && payload.tailscale_mode !== 'funnel') { showToast(tr('Choose Funnel for public links.', 'Chọn Funnel để tạo liên kết công khai.')); return null; }
    } else {
      payload.mode = $('tunnel-cf-mode').value === 'named' ? 'named' : 'quick';
      const field = $('tunnel-cf-static-url');
      if (field.value.trim() || payload.mode === 'named') {
        const url = tunnelUrl(field.value, payload.mode);
        if (!url) { showToast(tr('Enter a public HTTPS address without a path, query or fragment.', 'Nhập địa chỉ HTTPS công khai không kèm đường dẫn, truy vấn hoặc đoạn neo.')); return null; }
        payload.static_url = field.value = url;
      }
      if (payload.mode === 'named') {
        payload.token = $('tunnel-cf-token').value.trim();
        if (!payload.token) { showToast(tr('Named tunnels require a token.', 'Đường hầm có tên cần mã thông báo.')); return null; }
      }
      $('tunnel-cf-token').value = '';
    }
    const reply = await apiPost(ts ? '/api/actions/tunnel-tailscale' : '/api/actions/tunnel-cloudflare', payload);
    if (!reply.ok) { showToast(tr('Tunnel start failed. Check provider settings.', 'Không thể bật đường hầm. Kiểm tra cấu hình.')); return null; }
    const status = unwrapDeck(reply.body) || {};
    renderTunnelCard(status);
    return status;
  }

  async function enablePublicLink() {
    const revision = ++uiState.tunnelRevision;
    const provider = uiState.tunnelProvider;
    const project = currentProjectId();
    const cancelled = () => revision !== uiState.tunnelRevision || project !== currentProjectId() || uiState.tab !== 'connect';
    let status = await refreshTunnelStatus();
    if (cancelled()) return;
    if (!activeUrl(status) && status?.status !== 'starting') {
      status = await startTunnel(provider, true);
      if (!status) return;
    }
    for (let i = 0; i < 10 && !activeUrl(status) && status?.status !== 'error'; i++) {
      if (i) await new Promise((resolve) => setTimeout(resolve, 700));
      if (cancelled()) return;
      status = await refreshTunnelStatus();
    }
    const url = activeUrl(status);
    if (!url) { showToast(tr('Public URL is not ready. Check tunnel status and retry.', 'URL công khai chưa sẵn sàng. Kiểm tra đường hầm rồi thử lại.')); return; }
    if (cancelled()) return;
    if (hasCapability('bound_auth_v2')) {
      $('bound-relay').value = url;
      $('bound-auth-result').textContent = tr('Public relay available. Select the shared project and create a v2 invitation.', 'Relay công khai đã sẵn sàng. Chọn dự án chung và tạo lời mời v2.');
      return;
    }
    await runAction($('auth-export-btn'), () => generateCard(url));
  }

  function worktreeTarget() {
    const scope = projectScope();
    const branch = $('worktree-branch').value.trim();
    const path = $('worktree-path').value.trim().replace(/\\/g, '/');
    if (!scope.project_id || !/^[a-z0-9_][a-z0-9._/-]{0,254}$/i.test(branch) || branch.includes('..')
        || branch.split('/').some((part) => !part || part.startsWith('.') || part.endsWith('.') || part.endsWith('.lock'))
        || !path || path.length > 4096 || /[\p{Cc}:<>"|?*%]/u.test(path)
        || path.split('/').some((part) => !part || part.endsWith('.') || part.trim() !== part || /^\.git$/i.test(part))) {
      showToast(tr('Choose a project, branch and a path relative to the workspace.', 'Chọn dự án, nhánh và đường dẫn tương đối trong thư mục làm việc.'));
      return null;
    }
    return { ...scope, branch, path };
  }

  async function createWorktree() {
    const target = worktreeTarget();
    if (!target) return;
    const reply = await apiPost('/api/harness/worktree', { action: 'create', ...target });
    if (target.project_id !== currentProjectId()) return;
    if (!reply.ok) { showToast(`Worktree creation failed: ${formatErrorReply(reply)}`); return; }
    showToast('Isolated worktree created');
    await refreshHarnessState();
  }

  async function savePermissions() {
    const mode = String($('permission-mode')?.value || 'auto');
    const hooks_enabled = Boolean($('hooks-enabled-toggle')?.checked);
    const scope = projectScope();
    if (!scope.project_id) { showToast(tr('Select a project', 'Chọn dự án')); return; }
    ++uiState.harnessRevision;
    const reply = await apiPost('/api/harness/permissions', { mode, hooks_enabled, ...scope });
    if (scope.project_id !== currentProjectId() || mode !== $('permission-mode').value || hooks_enabled !== $('hooks-enabled-toggle').checked) return;
    if (!reply.ok) { showToast(`Permission update failed: ${formatErrorReply(reply)}`); return; }
    uiState.permissionDirty = false;
    $('permission-status-pill').textContent = mode;
    showToast(`Permission mode set to ${mode}; hooks ${hooks_enabled ? 'enabled' : 'disabled'}`);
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
    renderDaemonUpdateControls(info);
    const hasUpdate = Boolean(info.release_available ?? info.has_update);
    const badge = $('updates-badge');
    if (badge) {
      badge.classList.toggle('hidden', !hasUpdate);
      if (hasUpdate) badge.textContent = '1';
    }
    $('ver-quick-update-btn')?.classList.toggle('hidden', !hasUpdate);

    if ($('ver-current')) $('ver-current').textContent = String(info.current_version || '---');
    if ($('ver-latest')) $('ver-latest').textContent = info.latest_version ? String(info.latest_version) : '---';
    if ($('ver-checked-at')) {
      $('ver-checked-at').textContent = info.checked_at_ms ? new Date(Number(info.checked_at_ms)).toLocaleString() : 'just now';
    }
    const sourceText = info.update_scope === 'plugin' ? tr('External (plugin only)', 'Nguồn ngoài (chỉ plugin)') : String(info.source || (info.offline ? 'offline' : 'local'));
    if ($('ver-source')) $('ver-source').textContent = sourceText;

    const pill = $('ver-status-pill');
    if (pill) {
      if (hasUpdate) {
        pill.textContent = tr('Update available', 'Có bản cập nhật mới');
        pill.className = 'badge warning';
      } else if (info.offline) {
        pill.textContent = tr('Offline (local)', 'Ngoại tuyến (cục bộ)');
        pill.className = 'badge';
      } else {
        pill.textContent = tr('Up to date', 'Đã cập nhật');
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
        relBox.textContent = sourceText;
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

    applyCapabilities(uiState.capabilities);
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
    const hasUiOrSidecarChange = !dryRun && (
      Boolean(data.restart_required)
      || updated.some((rel) => String(rel).startsWith('sidecars/peer_ui/'))
    );
    if (data.restart_required || data.restart_guidance || hasUiOrSidecarChange) {
      entry.appendChild(el('div', 'card-body', String(data.restart_guidance || tr('Sidecar or UI assets updated. Click Reload Sidecar / Apply Update to refresh.', 'Tài nguyên UI hoặc sidecar đã cập nhật. Nhấn Tải lại Sidecar / Áp dụng cập nhật để làm mới.'))));
    }
    if (hasUiOrSidecarChange) {
      const actions = el('div', 'card-actions');
      const reloadBtn = el('button', 'ghost-btn sm', tr('Reload Sidecar / Apply Update', 'Tải lại Sidecar / Áp dụng cập nhật'));
      reloadBtn.type = 'button';
      reloadBtn.id = 'update-hot-reload-btn';
      reloadBtn.addEventListener('click', () => runAction(reloadBtn, async () => {
        const reloadRes = await triggerHotReloadRefresh();
        showToast(reloadRes?.restarting
          ? tr('Sidecar restarting with updated files...', 'Đang khởi động lại sidecar với tệp mới...')
          : tr('UI assets reloaded', 'Đã tải lại tài nguyên giao diện'));
      }));
      actions.appendChild(reloadBtn);
      entry.appendChild(actions);
    }
    logHost.replaceChildren(entry);
  }

  async function applyPluginUpdateRequest(mode, dryRun) {
    if (!hasCapability('plugin_update')) {
      showToast(tr('Plugin updates are unavailable in this browser.', 'Trình duyệt này không hỗ trợ cập nhật plugin.'));
      return;
    }
    if (uiState.updateInFlight) return;
    uiState.updateInFlight = true;
    const applyBtn = $('update-apply-btn');
    const quickBtn = $('ver-quick-update-btn');
    if (applyBtn) applyBtn.disabled = true;
    if (quickBtn) quickBtn.disabled = true;
    try {
      const res = await apiPost('/api/actions/update-apply', { mode, dry_run: dryRun });
      if (!res.ok) {
        showToast(tr(`Update failed: ${formatErrorReply(res)}`, `Cập nhật thất bại: ${formatErrorReply(res)}`));
        return;
      }
      renderUpdateLog(res.body);
      const data = unwrapDeck(res.body) || {};
      const updated = Array.isArray(data.files_updated) ? data.files_updated : [];
      const sidecarJsChanged = updated.some((rel) => ['sidecars/peer_ui/main.mjs', 'sidecars/peer_ui/lib/handler.mjs', 'sidecars/peer_ui/lib/node_client.mjs'].includes(rel));
      if (!dryRun && updated.some((rel) => String(rel).startsWith('sidecars/peer_ui/')) && !sidecarJsChanged) {
        try {
          await apiPost('/api/actions/hot-reload', {});
          bustStylesheetCache();
        } catch {
          // Ignore non-fatal cache-bust failures.
        }
      }
      showToast(dryRun
        ? tr(`Dry-run (${mode}) completed`, `Chạy thử (${mode}) hoàn tất`)
        : tr(`Plugin update (${mode}) applied`, `Đã áp dụng cập nhật plugin (${mode})`));
      await refreshVersionInfo(false);
    } catch (error) {
      showToast(tr(`Update failed: ${error?.message || error}`, `Cập nhật thất bại: ${error?.message || error}`));
    } finally {
      uiState.updateInFlight = false;
      applyCapabilities(uiState.capabilities);
    }
  }

  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  $('refresh-btn').addEventListener('click', () => { void smartRefresh(); });
  async function runAction(button, action) {
    if (button.disabled) return;
    button.disabled = true;
    try { await action(); }
    catch { showToast(tr('Request failed. Check the local node and retry.', 'Yêu cầu thất bại. Hãy kiểm tra nút cục bộ rồi thử lại.')); }
    finally { button.disabled = false; }
  }

  function onAction(id, action) {
    const button = $(id);
    button.addEventListener('click', () => runAction(button, action));
  }

  onAction('tunnel-enable-public-btn', enablePublicLink);
  $('sessions-search')?.addEventListener('input', () => renderSessionTree({ sessions: uiState.sessions }));
  $('provider-bridge-refresh-btn')?.addEventListener('click', () => { void runAction($('provider-bridge-refresh-btn'), refreshProviderBridge); });
  $('provider-bridge-observe-toggle-btn')?.addEventListener('click', () => {
    const current = uiState.providerBridge?.observe_only === true;
    uiState.providerObserveTarget = !current;
    const text = $('provider-bridge-observe-confirm-text');
    if (text) text.textContent = tr(
      `${uiState.providerObserveTarget ? 'Enable' : 'disable'} Observe-Only? Confirm to send this change to the daemon.`,
      `${uiState.providerObserveTarget ? 'Bật' : 'Tắt'} chế độ chỉ quan sát? Xác nhận để gửi thay đổi đến daemon.`,
    );
    $('provider-bridge-observe-confirm')?.classList.remove('hidden');
    $('provider-bridge-observe-confirm-submit')?.focus?.();
  });
  $('provider-bridge-observe-confirm-cancel')?.addEventListener('click', () => {
    uiState.providerObserveTarget = null;
    $('provider-bridge-observe-confirm')?.classList.add('hidden');
  });
  $('provider-bridge-observe-confirm-submit')?.addEventListener('click', () => {
    const button = $('provider-bridge-observe-confirm-submit');
    void runAction(button, async () => {
      const target = uiState.providerObserveTarget;
      if (typeof target !== 'boolean') return;
      const reply = await apiPost('/api/provider/observe-only', { enabled: target });
      $('provider-bridge-observe-confirm')?.classList.add('hidden');
      uiState.providerObserveTarget = null;
      if (!reply.ok) {
        setProviderBridgeError(`Observe-Only update failed: ${formatErrorReply(reply)}`);
        return;
      }
      await refreshProviderBridge();
    });
  });
  $('handoff-v2-prepare-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void runAction($('handoff-v2-prepare-btn'), prepareHandoffV2);
  });
  $('handoff-v2-copy-btn')?.addEventListener('click', () => {
    void copyTextWithFallback($('handoff-v2-capsule-json')?.value || '', tr('capsule JSON', 'JSON gói'), true);
  });
  $('handoff-v2-receive-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void runAction($('handoff-v2-receive-btn'), receiveHandoffV2);
  });
  $('conversation-pool-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void runAction($('conversation-submit'), async () => {
      const scope = projectScope();
      if (!scope.project_id || uiState.sessionScope !== new URLSearchParams(scope).toString() || !hasCapability('conversation_v1')) return;
      const action = $('conversation-action').value;
      const payload = { action, project_id: scope.project_id };
      const output = $('conversation-output');
      output.value = '';
      $('conversation-copy').disabled = true;
      try {
        if (action === 'create' || action === 'join') {
          payload.provider = $('conversation-provider').value.trim();
          payload.title = $('conversation-title').value.trim();
          payload.local_session_id = $('conversation-local-session').value;
          $('conversation-local-session').value = '';
          if (action === 'join') payload.invitation = JSON.parse($('conversation-input').value);
        } else if (action === 'invite') {
          payload.conversation_id = $('conversation-id').value.trim();
          payload.recipient_fp = $('conversation-peer').value.trim();
        } else if (action === 'import') {
          payload.card = JSON.parse($('conversation-input').value);
        } else return;
      } catch {
        $('conversation-status').textContent = 'Invalid signed JSON.';
        return;
      }
      const result = await apiPost('/api/sessions/conversation', payload);
      if (scope.project_id !== currentProjectId()) return;
      if (!result.ok) { $('conversation-status').textContent = 'Conversation action refused.'; return; }
      const data = unwrapDeck(result.body) || {};
      if (typeof data.conversation_id === 'string') $('conversation-id').value = data.conversation_id;
      const card = data.invitation ?? data.participant_card;
      if (card) { output.value = JSON.stringify(card, null, 2); $('conversation-copy').disabled = false; }
      $('conversation-status').textContent = 'Stored or signed locally. Share the signed output explicitly; no remote action was run.';
      await refreshSessions();
    });
  });
  onAction('conversation-copy', () => copyTextWithFallback($('conversation-output').value, 'Signed conversation JSON', true));
  $('conversation-board-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void runAction($('conversation-send'), async () => {
      const scope = projectScope();
      if (!scope.project_id || uiState.sessionScope !== new URLSearchParams(scope).toString() || !hasCapability('conversation_v1')) return;
      const thread_id = $('conversation-id').value.trim();
      const to = $('conversation-peer').value.trim();
      const text = $('conversation-message').value.trim();
      if (!/^conv-v1-[a-f0-9]{32}$/.test(thread_id) || !/^[a-f0-9]{8}$/.test(to) || !text) {
        $('conversation-status').textContent = 'Enter a shared conversation ID, participant fingerprint and message.';
        return;
      }
      const refText = $('conversation-ref').value.trim();
      const ref = refText ? Number(refText) : null;
      if (refText && (!Number.isSafeInteger(ref) || ref < 1)) { $('conversation-status').textContent = 'Invalid local reply sequence.'; return; }
      const result=await apiPost('/api/actions/board-post',{project_id:scope.project_id,channel:'general',thread_id,to,text,...(ref ? {ref_seq:ref} : {})});
      if (scope.project_id !== currentProjectId()) return;
      if (!result.ok) { $('conversation-status').textContent = 'Conversation post refused.'; return; }
      $('conversation-message').value='';
      $('conversation-ref').value='';
      $('conversation-status').textContent='Conversation message recorded; delivery may be queued.';
      await refreshDeck();
    });
  });
  onAction('conversation-read', async () => {
    const scope=projectScope();
    const id=$('conversation-id').value.trim();
    if (!scope.project_id || !/^conv-v1-[a-f0-9]{32}$/.test(id) || !hasCapability('conversation_v1')) return;
    const query=new URLSearchParams({project_id:scope.project_id,conversation_id:id,limit:'100'});
    const result=await apiGet(`/api/sessions/conversation-board?${query}`);
    if (scope.project_id!==currentProjectId() || id!==$('conversation-id').value.trim()) return;
    const host=$('conversation-history');
    host.replaceChildren();
    const data=unwrapDeck(result.body);
    if (!result.ok || !Array.isArray(data?.messages)) { host.textContent='Conversation history unavailable.';return; }
    for (const msg of data.messages) {
      const card=el('article','card');
      card.appendChild(el('div','card-meta mono', `#${msg.seq} · ${msg.author_fp}${msg.ref_seq ? ' · reply #'+msg.ref_seq : ''}`));
      let text=msg.text;
      if (typeof text !== 'string') { try { text=JSON.parse(msg.body_json ?? msg.body ?? '{}').text; } catch { text=''; } }
      card.appendChild(el('div','card-body',typeof text==='string' ? text : ''));
      host.appendChild(card);
    }
    if (!data.messages.length) host.textContent='No messages received for this conversation.';
  });
  onAction('sessions-sync-btn', async () => { await refreshSessions(); });
  onAction('sessions-more-btn', loadMoreSessions);
  onAction('session-fork-btn', async () => {
    if (!hasCapability('remote_fork')) {
      showToast(tr('Remote fork is unsupported by this node.', 'Nút này không hỗ trợ tách phiên từ xa.'));
      return;
    }
    const sessionId = $('session-selected-id').value;
    const scope = projectScope();
    if (!scope.project_id || new URLSearchParams(scope).toString() !== uiState.sessionScope || !uiState.sessions.some((item) => String(item.id) === sessionId)) {
      showToast(tr('Select a session in this project first', 'Chọn một phiên trong dự án này trước'));
      return;
    }
    const peerFp = String($('session-fork-peer')?.value || '').trim();
    const engine = String($('session-fork-engine')?.value || '').trim();
    const payload = { ...scope, session_id: sessionId };
    if (peerFp) payload.peer_fp = peerFp;
    if (engine) payload.engine = engine;
    const reply = await apiPost('/api/sessions/fork', payload);
    if (scope.project_id !== currentProjectId() || $('session-selected-id').value !== sessionId) return;
    const host = $('session-fork-result');
    if (!reply.ok) { if (host) host.textContent = `Fork failed: ${formatErrorReply(reply)}`; showToast(`Session fork failed: ${formatErrorReply(reply)}`); return; }
    const data = unwrapDeck(reply.body) || {};
    if (host) host.textContent = String(data.message || data.session_id || 'Fork / Continue request completed.');
    showToast('Session fork request completed');
  });
  $('log-level-filter')?.addEventListener('change', () => { void refreshOps(); });
  $('log-subsystem-filter')?.addEventListener('change', () => { void refreshOps(); });
  onAction('copy-debug-bundle-btn', async () => {
    const reply = await apiGet('/api/ops/debug-bundle');
    const data = reply.body?.data;
    const bundle = data?.bundle ?? data;
    if (!reply.ok || !bundle || data.redacted === false || bundle.redacted === false) {
      showToast(tr('Redacted debug bundle unavailable', 'Không có gói gỡ lỗi đã ẩn thông tin nhạy cảm'));
      return;
    }
    await copyTextWithFallback(typeof bundle === 'string' ? bundle : JSON.stringify(bundle), tr('Debug bundle', 'Gói gỡ lỗi'));
  });
  $('auto-mesh-toggle')?.addEventListener('change', async (event) => {
    const toggle = event.target;
    const requested = Boolean(toggle.checked);
    const previous = !requested;
    if (toggle.disabled) return;
    toggle.disabled = true;
    ++uiState.meshRevision;
    const project_id = currentProjectId();
    try {
      const reply = await apiPost('/api/mesh/settings', { auto_mesh: requested, project_id });
      if (project_id !== currentProjectId()) return;
      if (!reply.ok) throw new Error(formatErrorReply(reply));
      showToast(tr(`Auto-Mesh ${requested ? 'enabled' : 'disabled'}`, requested ? 'Đã bật Auto-Mesh' : 'Đã tắt Auto-Mesh'));
    } catch (error) {
      toggle.checked = previous;
      showToast(`Auto-Mesh update failed: ${error?.message || error}`);
    } finally {
      toggle.disabled = false;
      await refreshMeshStatus();
    }
  });
  onAction('worktree-create-btn', createWorktree);
  onAction('permission-save-btn', savePermissions);
  for (const input of [$('permission-mode'), $('hooks-enabled-toggle')]) input.addEventListener('change', () => {
    uiState.permissionDirty = true;
    $('permission-status-pill').textContent = tr('Unsaved', 'Chưa lưu');
  });

  $('project-filter').addEventListener('change', (ev) => {
    clearSessions();
    uiState.projectFilter = String(ev.target.value || '');
    uiState.projectRevision += 1;
    // Clear old content immediately, even if a previous snapshot is in flight.
    uiState.boardRenderSignature = null;
    renderEmpty($('board-list'), tr('Loading project messages…', 'Đang tải tin nhắn dự án…'));
    $('count-board').textContent = '0';
    syncBoardComposer(uiState.projectFilter.trim());
    uiState.permissionDirty = false;
    $('auth-export-output').value = '';
    $('auth-export-copy-btn').disabled = true;
    resetBoundProject(uiState.projectFilter.trim());
    $('auth-export-project').value = '';
    $('session-fork-peer').value = '';
    $('worktree-review-result').textContent = '';
    $('worktree-path').value = $('worktree-branch').value = '';
    setCallsign('@coordinator(Local)');
    eventController?.onProjectChanged(uiState.projectFilter.trim());
    if (uiState.tab !== 'connect') void refreshMeshStatus();
  });

  $('kill-switch-btn').addEventListener('click', () => {
    const btn = $('kill-switch-btn');
    return runAction(btn, async () => {
      const engage = !Boolean(uiState.deck?.killed);
      const res = await apiPost('/api/actions/kill-switch', { engage });
      if (!res.ok) {
        showToast(`Kill-switch failed: ${formatErrorReply(res)}`);
        return;
      }
      showToast(engage ? 'Kill-switch engaged' : 'Kill-switch released');
      await refreshDeck();
    });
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

  // ---- Connection Diagnostics ----------------------------------------------

  function transportBadgeClass(rawState) {
    const state = String(rawState || '').trim().toLowerCase();
    if (['online', 'direct_tcp', 'relay_ws_http', 'tunnel_ws_http'].includes(state)) return 'ok';
    if (['degraded', 'offline_outbox', 'backoff'].includes(state)) return 'warning';
    if (['killed', 'error'].includes(state)) return 'error';
    return 'stale';
  }

  function formatTransportPolicy(policy) {
    if (!policy || typeof policy !== 'object') return '';
    const mode = String(policy.mode || '').trim();
    if (!mode) return '';
    const rev = policy.revision != null ? ` rev ${policy.revision}` : '';
    const relays = Array.isArray(policy.approved_relays)
      ? policy.approved_relays.map((r) => String(r || '').trim()).filter(Boolean)
      : [];
    const relayText = relays.length ? ` · ${relays.join(', ')}` : '';
    return `${mode}${rev}${relayText}`;
  }

  function diagStatusPill(report) {
    const pill = $('diag-status-pill');
    if (!pill) return;
    pill.className = 'badge';
    if (!report || typeof report !== 'object') {
      pill.textContent = '—';
      return;
    }
    const state = String(report.transport_state || 'unknown').trim() || 'unknown';
    const online = Number(report.peers_online || 0);
    pill.classList.add(transportBadgeClass(state));
    pill.textContent = `${state} · ${online} online`;
  }

  function diagError(message) {
    const banner = $('diag-error');
    if (!banner) return;
    if (!message) { banner.textContent = ''; banner.classList.add('hidden'); return; }
    banner.textContent = String(message);
    banner.classList.remove('hidden');
  }

  function diagActionMessage(message) {
    const node = $('diag-action-msg');
    if (!node) return;
    node.textContent = String(message || '');
  }

  function diagFingerprintRow(peer) {
    return String(peer?.fingerprint || peer?.peer_fp || peer?.to || '').trim();
  }

  function renderConnectionDiagnostics(report) {
    const body = $('diag-table-body');
    if (!body) return;
    const peers = Array.isArray(report?.peers) ? report.peers : [];
    const relays = Array.isArray(report?.relays) ? report.relays : [];
    const cooldowns = Array.isArray(report?.cooldowns) ? report.cooldowns : [];
    const summary = $('diag-summary');
    if (summary) {
      const online = Number.isFinite(Number(report?.peers_online))
        ? Number(report.peers_online)
        : peers.filter((p) => p.online === true).length;
      const pending = Number(report?.outbox_pending || 0);
      const parts = [
        `${peers.length} peer${peers.length === 1 ? '' : 's'}`,
        `${online} online`,
        `${pending} outbox pending`,
      ];
      const policyLabel = formatTransportPolicy(report?.transport_policy);
      if (policyLabel) {
        parts.push(`mode ${policyLabel}`);
      }
      if (relays.length > 0) {
        const modes = [...new Set(relays.map((r) => String(r?.mode || '')).filter(Boolean))];
        parts.push(`${relays.length} relay${relays.length === 1 ? '' : 's'}${modes.length ? ` (${modes.join('/')})` : ''}`);
      }
      if (cooldowns.length > 0) {
        parts.push(`${cooldowns.length} cooldown${cooldowns.length === 1 ? '' : 's'}`);
      }
      summary.textContent = parts.join(' · ');
    }
    diagStatusPill(report);
    diagError('');

    const select = $('diag-peer');
    const selected = select ? select.value : '';
    const fragment = document.createDocumentFragment();
    const allOption = el('option', '', tr('Select peer for actions', 'Chọn nút để thao tác'));
    allOption.value = '';
    fragment.appendChild(allOption);
    for (const peer of peers) {
      const fp = diagFingerprintRow(peer);
      if (!fp) continue;
      const option = el('option', '', `${peer.display_name || fp} · ${fp.slice(0, 8)}${peer.project_id ? ` · ${peer.project_id}` : ''}`);
      option.value = fp;
      option.dataset.projectId = String(peer.project_id || '');
      fragment.appendChild(option);
    }
    if (select) {
      select.replaceChildren(fragment);
      if (peers.some((p) => diagFingerprintRow(p) === selected)) select.value = selected;
    }

    if (!peers.length) {
      const emptyRow = el('tr');
      const emptyCell = el('td', 'empty-state', tr('No paired peers yet.', 'Chưa có nút nào.'));
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      body.replaceChildren(emptyRow);
      return;
    }
    const rows = document.createDocumentFragment();
    for (const peer of peers) {
      const fp = diagFingerprintRow(peer);
      const trEl = el('tr');
      const peerLabel = peer.display_name && fp ? `${peer.display_name} (${fp.slice(0, 8)})` : (peer.display_name || fp || '—');
      trEl.appendChild(el('td', 'mono', peerLabel));
      const routeText = peer.route || peer.transport_path || 'offline_outbox';
      const peerMode = peer.transport_mode ? String(peer.transport_mode) : '';
      const peerRev = peer.policy_revision != null ? ` r${peer.policy_revision}` : '';
      const peerRelays = Array.isArray(peer.approved_relays)
        ? peer.approved_relays.map((r) => String(r || '').trim()).filter(Boolean)
        : [];
      const routeCell = el('td', 'mono', routeText);
      if (peerMode) {
        routeCell.appendChild(el('span', 'meta-text', ` · ${peerMode}${peerRev}`));
      }
      if (peerRelays.length) {
        routeCell.appendChild(el('span', 'meta-text', ` (${peerRelays.join(', ')})`));
      }
      trEl.appendChild(routeCell);
      const status = peer.last_probe_status ?? peer.status;
      const statusCell = el('td');
      statusCell.appendChild(el('span', `badge ${probeStatusClass(status)}`, status == null ? '—' : String(status)));
      if (peer.last_probe_at_ms != null) {
        statusCell.appendChild(el('span', 'meta-text', ` ${formatAgo(peer.last_probe_at_ms)}`));
      }
      trEl.appendChild(statusCell);
      trEl.appendChild(el('td', '', peer.last_probe_detail ?? peer.detail ?? '—'));
      const latency = peer.last_probe_latency_ms ?? peer.latency_ms;
      trEl.appendChild(el('td', 'mono', latency == null ? '—' : `${latency} ms`));
      const stateCell = el('td', 'mono');
      const pendingCount = Number(peer.outbox_pending || 0);
      const onlineText = peerPresenceLabel(peer);
      stateCell.appendChild(el('span', `badge ${peer.online === true ? 'ok' : 'warning'}`, onlineText));
      if (peer.presence_mode === 'authenticated' && peer.last_verified_at_ms != null) {
        stateCell.appendChild(el('span', 'meta-text', ` · verified ${formatAgo(peer.last_verified_at_ms)}`));
      }
      if (pendingCount > 0) {
        stateCell.appendChild(el('span', 'meta-text', ` · ${pendingCount} pending`));
      }
      trEl.appendChild(stateCell);
      rows.appendChild(trEl);
    }
    body.replaceChildren(rows);
  }

  async function refreshConnectionDiagnostics() {
    try {
      const projectId = currentProjectId();
      const query = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
      const reply = await apiGet(`/api/connection/report${query}`);
      if (!reply.ok) {
        diagError(`Unable to reach local PeerPact node (${reply.status}): ${formatErrorReply(reply)}`);
        return;
      }
      const data = unwrapDeck(reply.body) || {};
      renderConnectionDiagnostics(data);
    } catch (err) {
      diagError(`Diagnostics refresh failed: ${err?.message || err}`);
    }
  }

  async function submitReconnect() {
    const select = $('diag-peer');
    const fp = select ? select.value.trim() : '';
    if (!fp) {
      const msg = tr('Select a peer to reconnect.', 'Vui lòng chọn nút để kết nối lại.');
      diagError(msg);
      showToast(msg);
      return;
    }
    const btn = $('diag-reconnect-btn');
    const option = select.selectedOptions?.[0]
      ?? [...(select.querySelectorAll?.('option') || [])].find((opt) => opt.value === fp);
    const projectId = String(option?.dataset?.projectId || currentProjectId() || '').trim();
    const payload = { fp, timeout_ms: 5000 };
    if (projectId) payload.project_id = projectId;
    if (btn) btn.disabled = true;
    diagError('');
    diagActionMessage('');
    try {
      const reply = await apiPost('/api/actions/peer-reconnect', payload);
      if (!reply.ok) {
        const msg = `Reconnect failed: ${formatErrorReply(reply)}`;
        diagError(msg);
        diagActionMessage(msg);
        showToast(tr(msg, `Kết nối lại thất bại: ${formatErrorReply(reply)}`));
        return;
      }
      const data = unwrapDeck(reply.body) || {};
      const probe = data.probe || {};
      const probeStatus = Number(probe.status);
      const latency = Number.isFinite(Number(probe.latency_ms)) ? `${probe.latency_ms} ms` : '—';
      const route = String(probe.route || probe.transport_path || 'unknown');
      await refreshConnectionDiagnostics();
      if (probeStatus === 200) {
        const okMsg = `Reconnect ACK 200: ${fp.slice(0, 8)} via ${route} (${latency})`;
        diagActionMessage(okMsg);
        showToast(tr(okMsg, `Kết nối lại thành công (200): ${fp.slice(0, 8)}`));
      } else {
        const detail = probe.detail ? `: ${probe.detail}` : '';
        const failMsg = `Reconnect probe failed (status ${Number.isFinite(probeStatus) ? probeStatus : 'unknown'}${detail})`;
        diagError(failMsg);
        diagActionMessage(failMsg);
        showToast(tr(failMsg, `Kiểm tra kết nối lại thất bại (${probeStatus})`));
      }
    } catch (error) {
      const msg = `Reconnect error: ${error?.message || error}`;
      diagError(msg);
      diagActionMessage(msg);
      showToast(tr(msg, `Lỗi kết nối lại: ${error?.message || error}`));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function setRepairFormVisible(visible) {
    const form = $('diag-repair-form');
    const toggleBtn = $('diag-repair-btn');
    if (form) form.classList.toggle('hidden', !visible);
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', visible ? 'true' : 'false');
  }

  function toggleRepairForm() {
    const form = $('diag-repair-form');
    const nextOpen = Boolean(form && form.classList.contains('hidden'));
    setRepairFormVisible(nextOpen);
    if (nextOpen) $('diag-endpoint')?.focus?.();
  }

  function resetRepairFormInputs() {
    const ep = $('diag-endpoint');
    const rl = $('diag-relay-url');
    const cep = $('diag-clear-endpoint');
    const crl = $('diag-clear-relay');
    if (ep) ep.value = '';
    if (rl) rl.value = '';
    if (cep) cep.checked = false;
    if (crl) crl.checked = false;
  }

  async function submitRepairRoute() {
    const select = $('diag-peer');
    const fp = select ? select.value.trim() : '';
    if (!fp) {
      const msg = tr('Select a peer to repair route.', 'Vui lòng chọn nút để sửa đường đi.');
      diagError(msg);
      showToast(msg);
      return;
    }
    const endpointRaw = ($('diag-endpoint')?.value || '').trim();
    const relayRaw = ($('diag-relay-url')?.value || '').trim();
    const clearEndpoint = Boolean($('diag-clear-endpoint')?.checked);
    const clearRelay = Boolean($('diag-clear-relay')?.checked);

    if (clearEndpoint && endpointRaw !== '') {
      const msg = tr('Choose either a new endpoint or Clear endpoint, not both.', 'Chỉ chọn nhập điểm cuối mới hoặc Xóa điểm cuối, không chọn cả hai.');
      diagError(msg);
      showToast(msg);
      return;
    }
    if (clearRelay && relayRaw !== '') {
      const msg = tr('Choose either a new relay URL or Clear relay URL, not both.', 'Chỉ chọn nhập URL trung gian mới hoặc Xóa URL trung gian, không chọn cả hai.');
      diagError(msg);
      showToast(msg);
      return;
    }

    const body = { fp };
    let changed = false;
    if (clearEndpoint) { body.endpoint = null; changed = true; }
    else if (endpointRaw !== '') { body.endpoint = endpointRaw; changed = true; }
    if (clearRelay) { body.relay_url = null; changed = true; }
    else if (relayRaw !== '') { body.relay_url = relayRaw; changed = true; }

    if (!changed) {
      const msg = tr('Enter an endpoint/relay URL or check an explicit Clear option.', 'Nhập điểm cuối/URL trung gian hoặc chọn Xóa tường minh.');
      diagError(msg);
      showToast(msg);
      return;
    }
    const btn = $('diag-apply-route-btn');
    if (btn) btn.disabled = true;
    diagError('');
    diagActionMessage('');
    try {
      const reply = await apiPost('/api/actions/peer-route', body);
      if (!reply.ok) {
        const msg = `Route repair failed: ${formatErrorReply(reply)}`;
        diagError(msg);
        diagActionMessage(msg);
        showToast(tr(msg, `Sửa đường đi thất bại: ${formatErrorReply(reply)}`));
        return;
      }
      resetRepairFormInputs();
      setRepairFormVisible(false);
      await refreshConnectionDiagnostics();
      const okMsg = `Route updated: ${fp.slice(0, 8)}`;
      diagActionMessage(okMsg);
      showToast(tr('Route repaired', 'Đã sửa đường đi'));
    } catch (error) {
      const msg = `Route error: ${error?.message || error}`;
      diagError(msg);
      diagActionMessage(msg);
      showToast(tr(msg, `Lỗi đường đi: ${error?.message || error}`));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function cancelRepairForm() {
    resetRepairFormInputs();
    setRepairFormVisible(false);
    $('diag-repair-btn')?.focus?.();
  }

  $('probe-btn')?.addEventListener('click', () => { void submitProbe(); });

  $('diag-refresh-btn')?.addEventListener('click', () => { void refreshConnectionDiagnostics(); });
  $('diag-reconnect-btn')?.addEventListener('click', () => { void submitReconnect(); });
  $('diag-repair-btn')?.addEventListener('click', () => { toggleRepairForm(); });
  $('diag-repair-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    void submitRepairRoute();
  });
  $('diag-repair-form')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      cancelRepairForm();
    }
  });
  $('diag-cancel-route-btn')?.addEventListener('click', () => { cancelRepairForm(); });

  $('board-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const button = ev.submitter || $('board-form').querySelector('button[type="submit"]');
    return runAction(button, async () => {
      const text = $('board-text').value.trim();
      if (!text) return;
      const payload = { text };
      const projectId = uiState.boardComposerProject;
      if (!projectId || projectId !== currentProjectId() || uiState.loadedProjectRevision !== uiState.projectRevision) {
        showToast(tr('Select a project in the Project filter and wait for it to load.', 'Chọn dự án trong bộ lọc Dự án và chờ tải xong.'));
        return;
      }
      if (!isBoardProjectId(projectId) || !knownBoardProjects(uiState.deck).has(projectId)) {
        showToast(tr('Choose an existing Project ID from the filter suggestions, not a message badge or channel.', 'Chọn mã dự án có sẵn từ gợi ý bộ lọc, không dán nhãn tin nhắn hoặc kênh.'));
        return;
      }
      const originalDraft = $('board-text').value;
      const channel = $('board-channel').value.trim();
      const to = $('board-to').value.trim();
      payload.project_id = projectId;
      if (channel) payload.channel = channel;
      if (to) payload.to = to;
      const res = await apiPost('/api/actions/board-post', payload);
      if (!res.ok) {
        showToast(`Board post failed: ${formatErrorReply(res)}`);
        return;
      }
      if (uiState.boardComposerProject === projectId && $('board-text').value === originalDraft) $('board-text').value = '';
      else if (uiState.boardComposerProject !== projectId) {
        const saved = uiState.boardDrafts.get(projectId);
        if (saved?.[0] === originalDraft) saved[0] = '';
      }
      showToast(tr('Board message recorded. Delivery may be queued.', 'Đã lưu tin nhắn. Có thể đang chờ gửi.'));
      await refreshDeck();
    });
  });

  $('workflow-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const button = ev.submitter || $('workflow-form').querySelector('button[type="submit"]');
    return runAction(button, async () => {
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
  });

  $('node-profile-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const btn = $('node-profile-save');
    return runAction(btn, async () => {
      const ai_model = $('node-profile-model')?.value.trim() || '';
      const ai_provider = $('node-profile-provider')?.value.trim() || '';
      const adapter = $('node-profile-adapter')?.value.trim() || '';
      if (!ai_model) {
        showToast('Enter an AI model name');
        return;
      }
      const payload = { ai_model };
      if (ai_provider) payload.ai_provider = ai_provider;
      if (adapter) payload.adapter = adapter;
      const res = await apiPost('/api/actions/node-profile', payload);
      if (!res.ok) {
        showToast(`Model update failed: ${formatErrorReply(res)}`);
        return;
      }
      showToast(`Local AI model set to ${ai_model}`);
      await refreshDeck();
    });
  });

  for (const btn of document.querySelectorAll('[data-tunnel-provider]')) {
    btn.addEventListener('click', () => setTunnelProviderView(btn.getAttribute('data-tunnel-provider')));
  }

  $('tunnel-cf-mode')?.addEventListener('change', () => syncCloudflareModeFields());

  $('tunnel-copy-url-btn')?.addEventListener('click', () => {
    const url = activeUrl(uiState.tunnel);
    if (url) void copyTextWithFallback(url, 'Tunnel URL');
  });

  for (const [key, provider] of [['cf', 'cloudflare'], ['ts', 'tailscale']]) {
    $(`tunnel-${key}-panel`).addEventListener('submit', (ev) => {
      ev.preventDefault();
      return runAction($(`tunnel-${key}-start-btn`), async () => {
        const status = await startTunnel(provider);
        if (!status) return;
        showToast(tr('Tunnel status', 'Trạng thái đường hầm') + `: ${status.status || 'starting'}`);
        await refreshDeck();
      });
    });
  }

  async function stopActiveTunnel() {
    ++uiState.tunnelRevision;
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

  onAction('tunnel-stop-btn', stopActiveTunnel);
  onAction('tunnel-ts-stop-btn', stopActiveTunnel);

  onAction('tunnel-ts-check-btn', async () => {
    const res = await apiGet('/api/tunnel/tailscale-check');
    if (!res.ok) {
      showToast(`Tailscale check failed: ${formatErrorReply(res)}`);
      return;
    }
    const info = unwrapDeck(res.body);
    if (info) renderTailscaleCheck(info);
  });

  // Explicit recipient-bound pairing. The browser previews only public identity
  // fields; the daemon owns signature verification and session state.
  let boundRevision = 0;
  let boundBusy = false;
  let boundLocalOpening = null;
  const boundKinds = {open:'peerpact-bound-opening-v2',reply:'peerpact-bound-reply-v2'};
  const keyHex = (value, length) => typeof value === 'string' && value.length === length && /^[a-f0-9]+$/i.test(value);
  const boundProjectValid = id => typeof id === 'string' && id === id.trim() && id.length > 0 && new TextEncoder().encode(id).length <= 128 && !/[\p{Cc}\p{Cf}]/u.test(id) && !/^#\d+\s*·\s*.+:/.test(id);
  function parseBoundCard(text, kind, project) {
    if (typeof text !== 'string' || !text.trim() || new TextEncoder().encode(text).length > 32768) throw Error('Complete JSON card required (max 32 KiB).');
    let card; try {card=JSON.parse(text);} catch {throw Error('Invalid JSON; paste the complete signed card.');}
    const exactKeys = (v, keys) => v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === keys.length && keys.every(k=>Object.hasOwn(v,k));
    const nested = v => {
      const allowed = ['schema','format_version','project_id','fingerprint','signing_key','static_key','display_name','github_username','os_arch','peer_endpoint','relay_url','auth_epoch_salt','expires_at_ms','signature'];
      if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).some(k=>!allowed.includes(k)) || v.schema !== 1 || v.format_version !== 'peerpact-peer-auth-v1'
          || !boundProjectValid(v.project_id) || v.project_id !== project || !keyHex(v.fingerprint,8) || !keyHex(v.signing_key,64) || !keyHex(v.static_key,64)
          || !keyHex(v.auth_epoch_salt,32) || !keyHex(v.signature,128) || !Number.isSafeInteger(v.expires_at_ms) || v.expires_at_ms <= Date.now()
          || typeof v.display_name !== 'string' || typeof v.os_arch !== 'string') throw Error('Invalid, expired, or different-project public identity; verify the exact project and card.');
      return v;
    };
    const opening = v => {
      if (!exactKeys(v,['format','card','signature']) || v.format !== boundKinds.open || !keyHex(v.signature,128)) throw Error('Expected a complete signed v2 invitation, not a legacy card.');
      return nested(v.card);
    };
    if (!boundProjectValid(project)) throw Error('Enter the exact shared Project ID first.');
    if (kind === 'open') return {raw:card,issuer:opening(card)};
    if (!exactKeys(card,['format','opening','responder','signature']) || card.format !== boundKinds.reply || !keyHex(card.signature,128)) throw Error('Expected a complete signed recipient-bound v2 reply.');
    return {raw:card,issuer:opening(card.opening),responder:nested(card.responder)};
  }
  function showBoundIdentity(container, parsed, prefix = '') {
    const lines = [];
    for (const [label, identity] of [['Inviter',parsed.issuer],['Recipient',parsed.responder]]) {
      if (!identity) continue;
      lines.push(`${label}: ${identity.display_name} (${identity.fingerprint})`,
        `Project: ${identity.project_id}`,`Full signing key: ${identity.signing_key}`,`Full static key: ${identity.static_key}`,
        `Expires: ${new Date(identity.expires_at_ms).toLocaleString()}`);
    }
    container.textContent = [prefix,...lines].filter(Boolean).join('\n');
    container.style.whiteSpace='pre-wrap'; container.style.overflowWrap='anywhere';
  }
  function clearBoundOutput() {
    $('bound-auth-output').value='';
    $('bound-copy-btn').disabled=true;
    $('bound-local-preview').textContent='';
  }
  function resetBoundProject(value) {
    boundRevision++;
    boundLocalOpening=null;
    $('bound-project').value=value;
    clearBoundOutput();
    for (const id of ['bound-opening-input','bound-reply-input']) $(id).value='';
    for (const id of ['bound-opening-confirm','bound-reply-confirm']) $(id).checked=false;
    for (const id of ['bound-opening-preview','bound-reply-preview','bound-auth-result']) $(id).textContent='';
    if (boundBusy) $('bound-auth-result').textContent='A pairing request for the previous project may still finish. Check that project before retrying.';
  }
  function previewBoundInput(kind) {
    const isOpen=kind==='open', text=$(isOpen?'bound-opening-input':'bound-reply-input').value, output=$(isOpen?'bound-opening-preview':'bound-reply-preview');
    $(isOpen?'bound-opening-confirm':'bound-reply-confirm').checked=false;
    output.textContent='';
    if (!text.trim()) return;
    try { showBoundIdentity(output,parseBoundCard(text,kind,$('bound-project').value.trim()),'Unverified preview. Verify full identity via trusted channel; daemon validates signatures.'); }
    catch(e) {output.textContent=e.message;}
  }
  function boundOptions() {
    const project_id=$('bound-project').value.trim();
    if (!boundProjectValid(project_id)) throw Error('Enter a valid exact shared Project ID.');
    const ttl_secs=Number($('bound-ttl').value);
    if (![300,600].includes(ttl_secs)) throw Error('Choose a valid short lifetime.');
    const relay_url=$('bound-relay').value.trim(),endpoint=$('bound-endpoint').value.trim();
    if (relay_url && !tunnelUrl(relay_url)) throw Error('Use a valid HTTPS relay URL.');
    if (!relay_url && !endpoint) throw Error('Enter a reachable relay URL or direct endpoint; use the public-link setup if needed.');
    return {format:'json',project_id,ttl_secs,...(relay_url?{relay_url}:{}),...(endpoint?{endpoint}:{})};
  }
  function boundError(reply) {
    // No raw body or pasted card is echoed to screen/log/toast.
    const raw=reply?.body?.error, code=typeof raw==='object'?raw?.code:raw;
    const safe=typeof code==='string' && /^[a-zA-Z0-9_-]{1,64}$/.test(code)?code:'request_failed';
    return `Pairing refused (${safe}). Check project, expiry, signature, existing/revoked peer or consumed invitation. Do not reset or fall back to legacy.`;
  }
  function boundRole(id) {
    const role=$(id).value;
    if (!['observer','collaborator','owner'].includes(role)) throw Error('Choose an explicit local role.');
    return role;
  }
  async function submitBound(mode) {
    if (!hasCapability('bound_auth_v2') || boundBusy) return;
    boundBusy=true;
    const locked=['bound-project','bound-ttl','bound-relay','bound-endpoint','bound-opening-input','bound-reply-input','bound-reply-role','bound-import-role','bound-opening-confirm','bound-reply-confirm'];
    for (const id of locked) $(id).disabled=true;
    const revision=boundRevision;
    const result=$('bound-auth-result');
    result.textContent='';
    const project=$('bound-project').value.trim();
    try {
      if (!boundProjectValid(project)) throw Error('Enter a valid exact shared Project ID.');
      if (mode==='import') {
        const content=$('bound-reply-input').value;
        const parsed=parseBoundCard(content,'reply',project);
        if (!$('bound-reply-confirm').checked) throw Error('Verify the identities and approve the selected role first.');
        const fp=uiState.deck?.device_fp || uiState.deck?.local_node?.fingerprint;
        if (fp && parsed.issuer.fingerprint !== fp) throw Error('Reply addresses another local identity.');
        if (boundLocalOpening && (parsed.raw.opening.signature!==boundLocalOpening.raw.signature || parsed.issuer.signing_key!==boundLocalOpening.issuer.signing_key)) throw Error('Reply does not match the local invitation shown in this panel.');
        const role=boundRole('bound-import-role');
        const res=await apiPost('/api/actions/auth-import',{bound_mode:'reply',project_id:project,content,role});
        if (revision!==boundRevision) return;
        const data=unwrapDeck(res.body)||{};
        if (!res.ok) throw Error(boundError(res));
        if (data.bound_mode!=='reply'||data.project_id!==project||data.peer_fp!==parsed.responder.fingerprint||data.trust_state!=='pinned'||data.session_established!==true||data.pair_queued!==false||data.role!==role) throw Error('Daemon response did not confirm the exact pairing; check peers before retry.');
        result.textContent=`Authenticated session established and pinned: ${parsed.responder.fingerprint} · role ${role} · project ${project}. Online delivery not verified. Send a targeted Board message and verify a reply.`;
        $('bound-reply-confirm').checked=false;
        await refreshDeck(); return;
      }
      const payload={...boundOptions(),bound_mode:mode};
      let intended=null;
      if (mode==='reply') {
        const opening=$('bound-opening-input').value;
        intended=parseBoundCard(opening,'open',project);
        if (!$('bound-opening-confirm').checked) throw Error('Verify the inviter identity and approve the selected role first.');
        const local=uiState.deck?.device_fp || uiState.deck?.local_node?.fingerprint;
        if (local && local===intended.issuer.fingerprint) throw Error('Do not reply to your own invitation.');
        payload.bound_opening=opening; payload.role=boundRole('bound-reply-role');
      } else {
        // One opening per fresh peer. Creating another discards only the visible
        // copy, never revokes/resets an already-established daemon session.
        clearBoundOutput(); boundLocalOpening=null;
      }
      const res=await apiPost('/api/actions/auth-export',payload);
      if (revision!==boundRevision) return;
      const data=unwrapDeck(res.body)||{};
      if (!res.ok) throw Error(boundError(res));
      if (data.bound_mode!==mode || data.format!=='json'||typeof data.content!=='string') throw Error('Daemon did not return the requested v2 card. Both nodes must support v2.');
      const parsed=parseBoundCard(data.content,mode,project);
      const local=uiState.deck?.device_fp || uiState.deck?.local_node?.fingerprint;
      if (local && (mode==='open'?parsed.issuer.fingerprint:parsed.responder.fingerprint)!==local) throw Error('Daemon returned a card for another identity.');
      if (intended && (parsed.raw.opening.signature!==intended.raw.signature || parsed.issuer.signing_key!==intended.issuer.signing_key)) throw Error('Daemon reply did not match the exact invitation.');
      $('bound-auth-output').value=data.content; $('bound-copy-btn').disabled=false;
      showBoundIdentity($('bound-local-preview'),parsed,'Public identity in daemon-generated signed card:');
      if (mode==='open') {
        boundLocalOpening=parsed;
        result.textContent='Invitation created; no remote peer is pinned by this step. Share this complete JSON privately and wait for its signed reply.';
      } else {
        $('bound-opening-confirm').checked=false;
        result.textContent=`Inviter pinned locally with role ${payload.role}. Send this complete signed reply back; the inviter must import it before testing delivery. Online not verified.`;
        await refreshDeck();
      }
    } catch(e) { if (revision===boundRevision) result.textContent=e.message; }
    finally {boundBusy=false; for (const id of locked) $(id).disabled=false;}
  }
  $('bound-project').addEventListener('change',()=>{const next=$('bound-project').value.trim();resetBoundProject(next);});
  for (const [id,kind] of [['bound-opening-input','open'],['bound-reply-input','reply']]) {
    $(id).addEventListener('input',()=>{boundRevision++;previewBoundInput(kind);});
    $(id).addEventListener('change',()=>previewBoundInput(kind));
  }
  $('bound-reply-role').addEventListener('change',()=>{$('bound-opening-confirm').checked=false;});
  $('bound-import-role').addEventListener('change',()=>{$('bound-reply-confirm').checked=false;});
  for (const [form,btn,mode] of [['bound-open-form','bound-open-btn','open'],['bound-reply-form','bound-reply-btn','reply'],['bound-import-form','bound-import-btn','import']]) {
    $(form).addEventListener('submit',event=>{event.preventDefault();return runAction($(btn),()=>submitBound(mode));});
  }
  onAction('bound-copy-btn',()=>copyTextWithFallback($('bound-auth-output').value,'v2 signed JSON',true));

  async function generateCard(relayUrl = '') {
    const format = ['md', 'txt', 'json'].includes($('auth-export-format').value) ? $('auth-export-format').value : 'md';
    const ttl = Number($('auth-export-ttl').value);
    const ttl_secs = [3600, 86400, 604800].includes(ttl) ? ttl : 86400;
    const display_name = $('auth-export-name')?.value.trim() || '';
    const endpoint = $('auth-export-endpoint')?.value.trim() || '';
    const project = currentProjectId();
    const project_id = $('auth-export-project')?.value.trim() || project;
    const payload = { format, ttl_secs };
    if (relayUrl) payload.relay_url = relayUrl;
    if (display_name) payload.display_name = display_name;
    if (endpoint) payload.endpoint = endpoint;
    if (project_id) payload.project_id = project_id;
    const out = $('auth-export-output');
    out.value = '';
    $('auth-export-copy-btn').disabled = true;
    const res = await apiPost('/api/actions/auth-export', payload);
    const data = unwrapDeck(res.body) || {};
    if (project !== currentProjectId()) return;
    if (!res.ok || typeof data.card_text !== 'string' || !data.card_text.trim()) {
      showToast(tr('Could not generate a signed card.', 'Không thể tạo thẻ đã ký.'));
      return;
    }
    out.value = data.card_text;
    $('auth-export-copy-btn').disabled = false;
    const badge = $('auth-export-tunnel-badge');
    if (badge && (data.tunnel_injected || data.relay_url)) {
      badge.textContent = data.tunnel_injected
        ? `Tunnel injected: ${data.relay_url || ''}`
        : `Relay URL: ${data.relay_url}`;
      badge.className = 'badge ok';
      badge.dataset.source = data.tunnel_injected ? 'tunnel' : 'export-relay';
    }
    await copyTextWithFallback(out.value, tr('peerpact-auth card', 'thẻ peerpact-auth'), true);
  }

  $('auth-export-form').addEventListener('submit', (event) => {
    event.preventDefault();
    return runAction($('auth-export-btn'), () => generateCard());
  });

  onAction('auth-export-copy-btn', () => copyTextWithFallback($('auth-export-output').value, tr('peerpact-auth card', 'thẻ peerpact-auth'), true));

  $('auth-import-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const btn = $('auth-import-btn');
    return runAction(btn, async () => {
      const content = $('auth-import-input')?.value.trim() || '';
      if (!content) {
        showToast('Paste a peerpact-auth card first');
        return;
      }
      let inputFormat; try { inputFormat=JSON.parse(content)?.format; } catch { /* legacy text or markdown */ }
      if (Object.values(boundKinds).includes(inputFormat)) {
        showToast('Use the v2 pairing panel for signed v2 invitations/replies, not legacy import.');
        return;
      }
      const role = normalizeAuthRole($('auth-import-role')?.value);
      const accept_pair = Boolean($('auth-import-accept')?.checked);
      const res = await apiPost('/api/actions/auth-import', { content, role, accept_pair, ...(content.startsWith('[') ? { project_id: currentProjectId() } : {}) });
      if (!res.ok) {
        showToast(`Connect failed: ${formatErrorReply(res)}`);
        return;
      }
      const data = unwrapDeck(res.body) || {};
      const resultEl = $('auth-import-result');
      if (resultEl) {
        resultEl.className = 'confirm-box';
        const summary = Array.isArray(data.results) ? [
          'Imported ' + data.imported + ', skipped ' + data.skipped + ', rejected ' + data.rejected + ', failed ' + (data.failed || 0),
          ...data.results.map(r => '#' + (r.index + 1) + ' ' + (r.fingerprint || '') + ' ' + r.status + (r.reason ? ': ' + r.reason : '')),
        ].join('\n') : [
          `Connected peer ${data.display_name || data.peer_fp || 'unknown'} (${data.peer_fp || ''})`,
          `role: ${data.role || role}`,
          data.relay_url ? `relay: ${data.relay_url}` : '',
          data.endpoint ? `endpoint: ${data.endpoint}` : '',
          data.pair_queued ? 'pair handshake queued' : 'pinned',
        ].filter(Boolean).join(' · ');
        resultEl.textContent = summary;
      }
      showToast(Array.isArray(data.results) ? 'Imported ' + data.imported + ' cards; ' + data.rejected + ' rejected; ' + (data.failed || 0) + ' failed' : 'Peer card imported and pinned');
      await refreshDeck();
    });
  });

  $('ver-check-btn')?.addEventListener('click', () => {
    void refreshVersionInfo(true);
  });

  onAction('ver-quick-update-btn', () => applyPluginUpdateRequest('incremental', false));

  onAction('daemon-update-apply-btn', async () => {
    const res = await apiPost('/api/actions/hot-reload', { apply_daemon_update: true });
    const data = unwrapDeck(res.body) || {};
    if (res.status === 202 || data.queued || data.state === 'queuedUntilIdle') {
      renderDaemonUpdateControls(data);
      showToast(tr('Daemon update queued until active tasks, leases, and outbox drain.', 'Cập nhật daemon đang chờ tác vụ, quyền giữ và hộp thư đi hoàn tất.'));
      return;
    }
    if (!res.ok) {
      showToast(tr(`Daemon update failed: ${formatErrorReply(res)}`, `Cập nhật daemon thất bại: ${formatErrorReply(res)}`));
      return;
    }
    renderDaemonUpdateControls(data);
    showToast(tr('Daemon update applied', 'Đã áp dụng cập nhật daemon'));
    await Promise.all([refreshDeck(), refreshVersionInfo(false)]);
  });

  $('update-mode-incremental')?.addEventListener('click', () => {
    if ($('update-mode-incremental')) $('update-mode-incremental').checked = true;
    if ($('update-mode-clean')) $('update-mode-clean').checked = false;
  });
  $('update-mode-clean')?.addEventListener('click', () => {
    if ($('update-mode-clean')) $('update-mode-clean').checked = true;
    if ($('update-mode-incremental')) $('update-mode-incremental').checked = false;
  });

  $('update-apply-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const mode = $('update-mode-clean')?.checked ? 'clean' : 'incremental';
    const dry_run = Boolean($('update-dry-run')?.checked);
    return runAction($('update-apply-btn'), () => applyPluginUpdateRequest(mode, dry_run));
  });

  initHeaderControls();

  if (globalThis.PeerHive && typeof globalThis.PeerHive.mount === 'function') {
    uiState.hive = globalThis.PeerHive.mount({ isActive: () => uiState.tab === 'graph' });
  }

  syncCloudflareModeFields();
  eventController = createEventController({
    apiGet, apiPost, refreshDeck, refreshActivePanel, getProjectId: () => uiState.projectFilter.trim(),
    shouldReconcile: () => ['board', 'graph', 'tasks', 'peers', 'workflow'].includes(uiState.tab),
    // Sidecar fetch reaches the daemon host; a viewer-local WebSocket does not.
    setLiveStatus, WebSocketCtor: !window.sidecar?.fetch && typeof WebSocket === 'function' ? WebSocket : null,
    documentRef: document, windowRef: window,
  });
  void refreshDeck().finally(() => eventController.start());
  void refreshVersionInfo(false);

  // =========================================================================
  // M2 Structured Review UI
  // =========================================================================

  const m2 = (() => {
    const state = {
      worktrees: [],
      selected: null,
      activeTab: 'files',
      review: null,
      confirmOpen: false,
    };

    const els = {};
    const cache = (id) => { els[id] = $(id); return els[id]; };

    // --- el(): safe DOM builder (no HTML sink properties anywhere) -----------
    function el(tag, props = {}, ...children) {
      const node = document.createElement(tag);
      if (props.id) node.id = props.id;
      if (props.className) node.className = props.className;
      if (props.attrs) {
        for (const [k, v] of Object.entries(props.attrs)) {
          if (v === null || v === undefined) continue;
          if (k.startsWith('on') && typeof v === 'function') {
            node.addEventListener(k.slice(2).toLowerCase(), v);
          } else {
            node.setAttribute(k, String(v));
          }
        }
        delete props.attrs;
      }
      for (const [k, v] of Object.entries(props)) {
        if (k === 'id' || k === 'className' || k === 'attrs') continue;
        if (k === 'text') {
          node.textContent = v;
        } else if (k === 'html') {
          // Forbidden: HTML sink property. Use text nodes only.
          throw new Error('el(): html property is forbidden; use text or child nodes');
        } else if (typeof v === 'function' && k.startsWith('on')) {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
      for (const child of children) {
        if (child === null || child === undefined) continue;
        if (typeof child === 'string') {
          node.appendChild(document.createTextNode(child));
        } else if (child instanceof Node) {
          node.appendChild(child);
        } else if (Array.isArray(child)) {
          for (const c of child) {
            if (c instanceof Node) node.appendChild(c);
            else if (typeof c === 'string') node.appendChild(document.createTextNode(c));
          }
        }
      }
      return node;
    }

    function esc(text) {
      return document.createTextNode(String(text ?? ''));
    }

    // --- render helpers ------------------------------------------------------
    function badge(text, kind = '') {
      const b = el('span', { className: `tag-pill ${kind}`, attrs: { role: 'button', 'aria-pressed': 'false' } });
      b.textContent = text;
      return b;
    }

    function metaRow(label, value) {
      return el('div', { className: 'm2-worktree-meta' },
        el('span', { className: 'm2-field-label', text: label }),
        el('span', { className: 'mono', text: value })
      );
    }

    // --- worktree card -------------------------------------------------------
    function renderWorktreeCard(wt, selected) {
      const card = el('article', {
        className: `m2-worktree-card ${selected === wt.id ? 'selected' : ''}`,
        attrs: {
          'role': 'button',
          'tabindex': '0',
          'aria-selected': selected === wt.id ? 'true' : 'false',
          'aria-label': `Worktree ${wt.branch || wt.path}`,
        },
      }, [
        el('div', { className: 'm2-worktree-card-header' }, [
          el('span', { className: 'm2-worktree-branch', text: wt.branch || '—' }),
          el('span', { className: 'badge', text: wt.dirty ? 'dirty' : 'clean' }),
        ]),
        el('div', { className: 'm2-worktree-meta' }, [
          el('span', { text: 'base:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: wt.base || '—' }),
          el('span', { text: 'head:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: (wt.head || '').slice(0, 12) }),
          el('span', { text: 'ahead:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: String(wt.ahead ?? 0) }),
          el('span', { text: 'behind:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: String(wt.behind ?? 0) }),
          el('span', { text: 'epoch:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: String(wt.lease_epoch ?? '—') }),
          el('span', { text: 'checkpoint:', className: 'm2-field-label' }),
          el('span', { className: 'mono', text: wt.latest_checkpoint || 'none' }),
        ]),
      ]);

      const select = () => {
        state.selected = wt;
        document.querySelectorAll('.m2-worktree-card').forEach((c) => {
          c.classList.remove('selected');
          c.setAttribute('aria-selected', 'false');
        });
        card.classList.add('selected');
        card.setAttribute('aria-selected', 'true');
        if (wt.review) {
          renderReview(wt.review);
          const panel = $('m2-review-tabs');
          if (panel) panel.classList.remove('hidden');
        }
      };

      card.addEventListener('click', select);
      card.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          select();
        }
        if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') {
          ev.preventDefault();
          const cards = document.querySelectorAll('.m2-worktree-card');
          const idx = Array.from(cards).indexOf(card);
          const next = cards[(idx + 1) % cards.length];
          if (next) next.focus();
        }
        if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') {
          ev.preventDefault();
          const cards = document.querySelectorAll('.m2-worktree-card');
          const idx = Array.from(cards).indexOf(card);
          const prev = cards[(idx - 1 + cards.length) % cards.length];
          if (prev) prev.focus();
        }
      });

      return card;
    }

    function renderWorktreeList() {
      const container = $('worktree-list');
      if (!container) return;
      container.textContent = '';
      for (const wt of state.worktrees) {
        container.appendChild(renderWorktreeCard(wt, state.selected));
      }
    }

    // --- review rendering (Files / Checkpoints / Evidence) ------------------
    function renderReview(review) {
      state.review = review;

      // Files tab - separate committed vs working tree
      const committedList = $('m2-committed-files');
      const workingList = $('m2-working-tree-files');
      const committedFiles = review.committed_files ?? review.committed?.files ?? [];
      const workingFiles = review.working_tree_files ?? review.working_tree?.files ?? [];
      if (committedList) {
        committedList.textContent = '';
        for (const f of committedFiles) {
          committedList.appendChild(renderFileRow(f, 'committed'));
        }
      }
      if (workingList) {
        workingList.textContent = '';
        for (const f of workingFiles) {
          workingList.appendChild(renderFileRow(f, 'working-tree'));
        }
      }
      const count = $('m2-count-files');
      if (count) count.textContent = String(committedFiles.length + workingFiles.length);

      // Checkpoints tab
      const cpList = $('m2-checkpoints-list');
      if (cpList) {
        cpList.textContent = '';
        const cps = review.checkpoints || [];
        for (const cp of cps) {
          cpList.appendChild(renderCheckpointRow(cp));
        }
      }
      const cpCount = $('m2-count-checkpoints');
      if (cpCount) cpCount.textContent = String(review.checkpoints?.length ?? 0);

      // Evidence tab
      const evList = $('m2-evidence-list');
      const ev = Array.isArray(review.evidence)
        ? review.evidence
        : review.evidence && typeof review.evidence === 'object'
          ? [review.evidence]
          : [];
      if (evList) {
        evList.textContent = '';
        for (const e of ev) {
          evList.appendChild(renderEvidenceRow(e));
        }
      }
      const evCount = $('m2-count-evidence');
      if (evCount) evCount.textContent = String(ev.length);
    }

    function renderFileRow(f, section) {
      const row = el('div', {
        className: `m2-file-row ${section === 'working-tree' ? 'working-tree' : ''}`,
      }, [
        el('div', [
          el('span', { className: 'mono', text: f.path }),
          f.hunks && f.hunks.length
            ? el('div', {
                className: 'm2-hunk',
                text: f.hunks
                  .map((h) => h.text || [h.header, ...(h.lines || []).map((l) => `${l.kind || ''}${l.text || ''}`)].filter(Boolean).join('\n'))
                  .join('\n'),
              })
            : null,
        ]),
        el('span', { className: `m2-file-status ${f.status || 'modified'}` }, f.status || 'modified'),
        (f.binary ? el('span', { className: 'm2-file-badge binary', text: 'binary' }) : null),
        (f.truncated ? el('span', { className: 'm2-file-badge truncated', text: 'truncated' }) : null),
      ]);
      return row;
    }

    function renderCheckpointRow(cp) {
      const isData = cp.provenance === 'peer';
      return el('div', {
        className: `m2-checkpoint-row ${isData ? 'data' : ''}`,
      }, [
        el('div', [
          el('strong', { text: cp.type || 'checkpoint' }),
          el('span', { className: 'mono', text: ` · ${cp.id || '—'}` }),
        ]),
        el('div', { className: 'm2-checkpoint-meta' }, [
          el('span', { text: `provenance: ${cp.provenance || '—'}` }),
          el('span', { text: `captured: ${cp.captured_at || '—'}` }),
          isData ? el('span', { className: 'badge', text: 'DATA (peer)' }) : null,
        ]),
      ]);
    }

    function renderEvidenceRow(e) {
      const selfVerify = Boolean(e.verifier_fp && e.assignee_fp && e.verifier_fp === e.assignee_fp);
      return el('div', {
        className: `m2-evidence-row ${selfVerify ? 'error' : 'data'}`,
      }, [
        el('div', [
          el('strong', { text: e.check_type || 'verification' }),
          el('span', { className: 'mono', text: ` · ${e.status || (e.verified ? 'verified' : 'unverified')}` }),
        ]),
        el('div', { className: 'm2-evidence-meta' }, [
          el('span', { text: `digest: ${e.digest || '—'}` }),
          el('span', { text: `seq: #${e.seq || '—'}` }),
          selfVerify ? el('span', { className: 'badge error', text: 'self-verify forbidden (R8)' }) : null,
          el('span', { text: `risk: ${e.residual_risk || '—'}` }),
        ]),
      ]);
    }

    // --- confirmation panel --------------------------------------------------
    function openConfirm(review) {
      state.confirmOpen = true;
      const panel = $('m2-confirm-panel');
      const error = $('m2-confirm-error');
      if (panel) panel.classList.remove('hidden');
      if (error) error.classList.add('hidden');

      const fields = {
        'm2-confirm-branch': review.branch || '—',
        'm2-confirm-base': review.base_ref ?? (review.base || '—'),
        'm2-confirm-head-sha': review.worktree_head || review.expected_head_sha || '—',
        'm2-confirm-diff-sha': review.committed_diff_sha256 || review.expected_diff_sha256 || '—',
        'm2-confirm-dest-head': review.destination_head || review.expected_destination_head || '—',
        'm2-confirm-strategy': review.strategy || 'merge',
        'm2-confirm-dirty': review.worktree_dirty ? 'Yes' : review.dirty ? 'Yes' : 'No',
      };
      for (const [id, value] of Object.entries(fields)) {
        const el_ = $(id);
        if (el_) el_.textContent = value;
      }
    }

    function closeConfirm() {
      state.confirmOpen = false;
      const panel = $('m2-confirm-panel');
      if (panel) panel.classList.add('hidden');
    }

    // --- API -----------------------------------------------------------------
    async function reviewWorktree(worktreePath, workspace) {
      try {
        const res = await apiPost('/api/harness/integrate/action', {
          action: 'review',
          worktree_path: worktreePath,
          ...projectScope(),
          ...(workspace ? { workspace } : {}),
        });
        if (!res.ok) throw new Error(formatErrorReply(res));
        return unwrapDeck(res.body) || {};
      } catch (err) {
        showToast(`Review failed: ${err.message}`);
        throw err;
      }
    }

    async function integrateWorktree(worktreePath, workspace, preconditions) {
      try {
        const res = await apiPost('/api/harness/integrate/action', {
          action: 'integrate',
          review_id: preconditions.review_id,
          worktree_path: worktreePath,
          worktree_id: preconditions.worktree_id,
          lease_epoch: preconditions.lease_epoch,
          ...(workspace ? { workspace } : {}),
          expected_head_sha: preconditions.expected_head_sha,
          expected_diff_sha256: preconditions.expected_diff_sha256,
          expected_destination_head: preconditions.expected_destination_head,
          strategy: preconditions.strategy || 'merge',
          project_id: preconditions.project_id,
        });
        if (res.status === 409) {
          const errEl = $('m2-confirm-error');
          if (errEl) {
            errEl.classList.remove('hidden');
            errEl.textContent = 'Conflict required: worktree or destination has changed. Re-review before integrating.';
          }
          showToast('Integration rejected: conflict_required');
          return { ok: false, conflict_required: true };
        }
        if (!res.ok) throw new Error(formatErrorReply(res));
        showToast('Worktree integrated successfully');
        closeConfirm();
        await refreshHarnessState();
        return { ok: true, data: unwrapDeck(res.body) };
      } catch (err) {
        showToast(`Integrate failed: ${err.message}`);
        throw err;
      }
    }

    // --- init ----------------------------------------------------------------
    const reviewBtn = $('worktree-review-btn');
    if (reviewBtn) {
      reviewBtn.addEventListener('click', async () => {
        const branchInput = $('worktree-branch');
        const pathInput = $('worktree-path');
        const resultEl = $('worktree-review-result');
        if (!pathInput || !resultEl) return;

        const worktreePath = pathInput.value.trim();
        const workspace = '';
        if (!worktreePath) {
          showToast('Enter a worktree path first');
          return;
        }

        try {
          const review = await reviewWorktree(worktreePath, workspace);
          state.worktrees = [{
            id: worktreePath,
            path: worktreePath,
            branch: branchInput?.value || '—',
            base: review.destination_head ? review.destination_head.slice(0, 12) : '—',
            head: review.worktree_head ? review.worktree_head.slice(0, 12) : '—',
            dirty: Boolean(review.worktree_dirty ?? review.dirty ?? (typeof review.working_tree === 'string' ? review.working_tree.trim() : (review.working_tree?.total_files > 0))),
            ahead: review.ahead_commits ?? 0,
            behind: 0,
            worktree_id: review.worktree_id ?? worktreePath,
            lease_epoch: review.lease_epoch ?? '—',
            latest_checkpoint: '—',
            review,
          }];
          renderWorktreeList();
          renderReview(review);
          const tabs = $('m2-review-tabs');
          if (tabs) tabs.classList.remove('hidden');
        } catch {
          // error already shown
        }
      });
    }

    // Tab switching
    for (const tabId of ['m2-tab-files', 'm2-tab-checkpoints', 'm2-tab-evidence']) {
      const tab = $(tabId);
      if (tab) {
        tab.addEventListener('click', () => {
          const target = tab.dataset.tab;
          state.activeTab = target;
          document.querySelectorAll('.m2-tab').forEach((t) => {
            t.classList.remove('active');
            t.setAttribute('aria-selected', 'false');
          });
          tab.classList.add('active');
          tab.setAttribute('aria-selected', 'true');
          document.querySelectorAll('.m2-tabpanel').forEach((p) => {
            p.classList.add('hidden');
            p.classList.remove('active');
          });
          const panel = $(`m2-tabpanel-${target}`);
          if (panel) {
            panel.classList.remove('hidden');
            panel.classList.add('active');
          }
        });
        tab.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            tab.click();
          }
        });
      }
    }

    // Confirm panel buttons
    const confirmClose = $('m2-confirm-close');
    const confirmCancel = $('m2-confirm-cancel');
    const confirmIntegrate = $('m2-confirm-integrate');
    if (confirmClose) confirmClose.addEventListener('click', closeConfirm);
    if (confirmCancel) confirmCancel.addEventListener('click', closeConfirm);
    if (confirmIntegrate) {
      confirmIntegrate.addEventListener('click', async () => {
        const wt = state.selected;
        if (!wt || !wt.review) return;
        const preconditions = {
          review_id: wt.review.review_id,
          worktree_id: wt.review.worktree_id ?? wt.path,
          lease_epoch: wt.review.lease_epoch,
          expected_head_sha: wt.review.worktree_head,
          expected_diff_sha256: wt.review.committed_diff_sha256,
          expected_destination_head: wt.review.destination_head,
          strategy: 'merge',
          ...projectScope(),
        };
        await integrateWorktree(wt.path, '', preconditions);
      });
    }

    return { renderWorktreeList, openConfirm, closeConfirm };
  })();

  // Wire worktree-create-btn to refresh M2 list after creation
  const createBtn = $('worktree-create-btn');
  if (createBtn) {
    const origHandler = createBtn.onclick;
    createBtn.addEventListener('click', async () => {
      // Small delay to let the creation complete, then refresh
      setTimeout(() => { void m2.renderWorktreeList(); }, 500);
    });
  }

  void refreshHarnessState();
  void refreshMeshStatus();
})();
