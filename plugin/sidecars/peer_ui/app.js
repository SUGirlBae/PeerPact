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
    pollTimer: 0,
    inFlight: false,
    toastTimer: 0,
    tagDrafts: new Map(),
    membersSig: '',
    hive: null,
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
        card.appendChild(head);
        card.appendChild(el('div', 'card-body', extractBoardText(msg)));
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

    renderTasks(deck);
    renderWorkflowsAndGoals(deck);
    renderPeersAndLeases(deck);
    renderBoardAndAudit(deck);
    renderGraphTab(deck, graphSnapshot);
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
    }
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
    const res = await apiPost('/api/actions/workflow-run', payload);
    if (!res.ok) {
      showToast(`Workflow start failed: ${formatErrorReply(res)}`);
      return;
    }
    $('wf-goal').value = '';
    showToast(`Started ${mode} workflow`);
    await refreshDeck();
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

  void refreshDeck();
  schedulePoll();
})();
