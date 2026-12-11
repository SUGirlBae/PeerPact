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

  const logicApi = {
    canPauseTask,
    canResumeTask,
    parseTaskDeps,
    parseTaskPaths,
    orderNodesByDag,
    extractBoardText,
    unwrapDeck,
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
    pollTimer: 0,
    inFlight: false,
    toastTimer: 0,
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

  function renderPeersAndLeases(deck) {
    const peersContainer = $('peers-list');
    const leasesContainer = $('leases-list');
    const peers = Array.isArray(deck?.peers) ? deck.peers : [];
    const leases = Array.isArray(deck?.leases) ? deck.leases : [];
    $('count-peers').textContent = String(peers.length);

    if (peers.length === 0) {
      renderEmpty(peersContainer, 'No paired peers yet.');
    } else {
      const frag = document.createDocumentFragment();
      for (const peer of peers) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        const name = peer.display_name || peer.fingerprint || 'Peer';
        head.appendChild(el('div', 'card-title', name));
        const activity = peer.activity_state || (peer.online ? 'online' : 'offline');
        head.appendChild(el('span', `badge ${activity}`, activity));
        card.appendChild(head);

        const meta = el('div', 'card-meta');
        if (peer.fingerprint) meta.appendChild(el('span', 'mono', peer.fingerprint));
        if (peer.role) meta.appendChild(el('span', '', peer.role));
        if (peer.trust_state) meta.appendChild(el('span', '', peer.trust_state));
        if (peer.project_id) meta.appendChild(el('span', '', `project:${peer.project_id}`));
        if (peer.github_username) meta.appendChild(el('span', '', `@${peer.github_username}`));
        card.appendChild(meta);
        frag.appendChild(card);
      }
      peersContainer.replaceChildren(frag);
    }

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

  function renderDeck(deck) {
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
      if (deck) renderDeck(deck);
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

  void refreshDeck();
  schedulePoll();
})();
