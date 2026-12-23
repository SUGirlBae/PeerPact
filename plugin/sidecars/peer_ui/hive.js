// PeerPact Graph tab: swarm-style network/comms graph (SVG), timeline replay,
// and the Organization & Workflow Hive view with a click-to-inspect drawer.
//
// All DOM output uses document.createElement / createElementNS + textContent
// (never raw markup injection). Pure layout/grouping helpers are exposed on
// globalThis.__PEER_HIVE__ so they can be unit tested without a browser.

(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const VIEW_W = 720;
  const VIEW_H = 440;
  const NODE_R = 24;
  const DONE_TASK_STATES = new Set(['verified', 'completed', 'done', 'merged']);

  // ---------------------------------------------------------------------------
  // Pure helpers
  // ---------------------------------------------------------------------------

  const CATEGORY_BY_KIND = {
    mention: 'comms',
    broadcast: 'comms',
    unicast: 'comms',
    reply: 'comms',
    task_assign: 'task',
    task_verify: 'task',
    task_dep: 'task',
    reclaim: 'task',
    lease: 'lease',
    boost: 'boost',
    git_sync: 'git',
    transport: 'transport',
  };

  // Lane index per category: spreads parallel edges between the same two nodes.
  const CATEGORY_LANE = { transport: 0, comms: 1, task: 2, boost: 3, git: 4, lease: 5 };

  function edgeCategory(kind) {
    const key = String(kind || '');
    return Object.hasOwn(CATEGORY_BY_KIND, key) ? CATEGORY_BY_KIND[key] : 'comms';
  }

  function str(value) {
    return typeof value === 'string' ? value : (value === undefined || value === null ? '' : String(value));
  }

  function arr(value) {
    return Array.isArray(value) ? value : [];
  }

  function objArr(value) {
    return Array.isArray(value) ? value.filter((item) => item && typeof item === 'object') : [];
  }

  function shortFp(fp) {
    const s = str(fp);
    return s.length > 10 ? s.slice(0, 8) : s;
  }

  function nodeLabel(node) {
    return str(node?.display_name).trim() || shortFp(node?.id || node?.fingerprint) || 'node';
  }

  function truncate(text, max) {
    const s = str(text);
    return s.length > max ? `${s.slice(0, Math.max(1, max - 1))}\u2026` : s;
  }

  function formatAgo(ms, now = Date.now()) {
    const ts = Number(ms);
    if (!Number.isFinite(ts) || ts <= 0) return 'never';
    const diff = Math.max(0, now - ts);
    const sec = Math.floor(diff / 1000);
    if (sec < 10) return 'just now';
    if (sec < 60) return `${sec}s ago`;
    const min = Math.floor(sec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.floor(min / 60);
    if (hr < 48) return `${hr}h ago`;
    return `${Math.floor(hr / 24)}d ago`;
  }

  /**
   * Return the edges allowed by the current filters and replay cutoff.
   * `cutoffMs === null` means live (no time limit). Link-state (transport) and
   * lease edges are structural and never time-filtered.
   */
  function filterEdges(edges, filters, cutoffMs = null) {
    const f = filters || {};
    const out = [];
    for (const e of objArr(edges)) {
      if (!e.from || !e.to) continue;
      const cat = edgeCategory(e.kind);
      if (cat === 'transport' && f.transport === false) continue;
      if ((cat === 'task' || cat === 'lease') && f.task === false) continue;
      if (cat === 'boost' && f.boost === false) continue;
      if (cat === 'git' && f.git === false) continue;
      const broadcast = e.kind === 'broadcast' || /@all\b/i.test(str(e.label));
      if (broadcast && f.atAll === false) continue;
      if (cutoffMs !== null && cat !== 'transport' && cat !== 'lease' && Number(e.ts_ms) > cutoffMs) continue;
      out.push(e);
    }
    return out;
  }

  /** Collapse parallel directional edges of one category into a weighted edge. */
  function aggregateEdges(edges) {
    const map = new Map();
    for (const e of objArr(edges)) {
      if (!e.from || !e.to) continue;
      const cat = edgeCategory(e.kind);
      const key = `${cat}|${e.from}|${e.to}`;
      let agg = map.get(key);
      if (!agg) {
        agg = {
          key,
          category: cat,
          from: e.from,
          to: e.to,
          count: 0,
          kinds: [],
          state: '',
          label: '',
          transport_path: '',
          latest_ts: 0,
          observed_intents: 0,
          observed_receipts: 0,
        };
        map.set(key, agg);
      }
      agg.count += cat === 'transport' ? Math.max(1, Number(e.weight) || 1) : 1;
      if (!agg.kinds.includes(e.kind)) agg.kinds.push(e.kind);
      if (e.state === 'sender_reported') agg.observed_intents += 1;
      if (e.state === 'recipient_reported') agg.observed_receipts += 1;
      if (e.state) agg.state = str(e.state);
      if (!agg.label && e.label) agg.label = str(e.label);
      if (e.transport_path) agg.transport_path = str(e.transport_path);
      agg.latest_ts = Math.max(agg.latest_ts, Number(e.ts_ms) || 0);
    }
    return [...map.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  }

  /** Structural routes and locally observed traffic are different evidence. */
  function edgeEvidence(agg, selfId) {
    if (agg.category === 'transport') {
      const state = agg.state === 'online' ? 'online' : agg.state === 'offline' ? 'offline' : 'unknown';
      const pending = Math.max(0, agg.count - 1);
      return { kind: `link-${state}`, caption: `${state}${pending ? ` · queued ${pending}` : ''}`, directional: false };
    }
    if (agg.category !== 'comms') return { kind: 'activity', caption: '', directional: true };
    if (agg.from === selfId) {
      return { kind: 'outgoing', caption: 'outgoing · delivery unconfirmed', directional: true };
    }
    if (agg.to === selfId) {
      const reply = agg.kinds.includes('reply');
      return { kind: reply ? 'received-reply' : 'received', caption: reply ? 'received reply' : 'received', directional: true };
    }
    const observations = (agg.observed_intents || 0) + (agg.observed_receipts || 0);
    if (observations > 0) {
      const reports = agg.observed_receipts || 0;
      const caption = observations === 1
        ? (reports ? 'metadata · recipient reported persisted' : 'metadata · delivery unconfirmed')
        : `metadata · ${reports}/${observations} recipient reports`;
      return { kind: 'replicated', caption, directional: true };
    }
    return { kind: 'replicated', caption: 'replicated activity', directional: true };
  }

  /** Ellipse layout; the local node sits at the top, peers follow clockwise. */
  function computeLayout(nodes, selfId, width = VIEW_W, height = VIEW_H) {
    const pos = new Map();
    const list = objArr(nodes).filter((node) => node.id !== undefined && node.id !== null);
    const n = list.length;
    if (n === 0) return pos;
    const cx = width / 2;
    const cy = height / 2;
    if (n === 1) {
      pos.set(list[0].id, { x: cx, y: cy });
      return pos;
    }
    const ordered = [...list].sort((a, b) => {
      const aSelf = a.id === selfId || a.is_self === true;
      const bSelf = b.id === selfId || b.is_self === true;
      if (aSelf !== bSelf) return aSelf ? -1 : 1;
      const byName = nodeLabel(a).localeCompare(nodeLabel(b));
      return byName !== 0 ? byName : str(a.id).localeCompare(str(b.id));
    });
    const rx = width * 0.34;
    const ry = height * 0.28;
    ordered.forEach((node, i) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
      pos.set(node.id, { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) });
    });
    return pos;
  }

  /** Quadratic-curve geometry with endpoints trimmed to the node radius. */
  function curvedGeometry(p1, p2, radius, bow) {
    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const dist = Math.hypot(dx, dy) || 1;
    const nx = -dy / dist;
    const ny = dx / dist;
    const bowPx = Math.min(70, dist * 0.16) * bow;
    const c = { x: (p1.x + p2.x) / 2 + nx * bowPx, y: (p1.y + p2.y) / 2 + ny * bowPx };
    const trim = (from, ctl, r) => {
      const vx = ctl.x - from.x;
      const vy = ctl.y - from.y;
      const len = Math.hypot(vx, vy) || 1;
      return { x: from.x + (vx / len) * r, y: from.y + (vy / len) * r };
    };
    const s = trim(p1, c, radius);
    const e = trim(p2, c, radius + 5);
    const mid = { x: 0.25 * s.x + 0.5 * c.x + 0.25 * e.x, y: 0.25 * s.y + 0.5 * c.y + 0.25 * e.y };
    const round = (v) => Math.round(v * 10) / 10;
    return {
      d: `M ${round(s.x)} ${round(s.y)} Q ${round(c.x)} ${round(c.y)} ${round(e.x)} ${round(e.y)}`,
      mid: { x: round(mid.x), y: round(mid.y) },
    };
  }

  function selfLoopGeometry(p, radius) {
    const x = p.x;
    const y = p.y - radius;
    return {
      d: `M ${x - 9} ${y} C ${x - 40} ${y - 46} ${x + 40} ${y - 46} ${x + 9} ${y}`,
      mid: { x, y: y - 34 },
    };
  }

  function sortFlows(flows) {
    return [...objArr(flows)].sort((a, b) => (
      (Number(a.ts_ms) || 0) - (Number(b.ts_ms) || 0)
      || (Number(a.seq) || 0) - (Number(b.seq) || 0)
      || str(a.id).localeCompare(str(b.id))
    ));
  }

  /** Timestamp cutoff for replay step `index` (applied-event count); null means live. */
  function replayCutoff(flows, index) {
    if (index === null || index === undefined) return null;
    if (index <= 0) return -Infinity;
    const last = flows[Math.min(index, flows.length) - 1];
    return last ? Number(last.ts_ms) || 0 : -Infinity;
  }

  function aiModelLabel(node) {
    const model = str(node?.ai_model).trim();
    return model || 'unknown';
  }

  function describeFlow(flow) {
    if (!flow) return '';
    const from = str(flow.from_name) || shortFp(flow.from_fp) || 'node';
    const to = str(flow.to_name) || shortFp(flow.to_fp) || 'all';
    const fromModel = str(flow.from_model).trim();
    const toModel = str(flow.to_model).trim();
    const fromPart = fromModel ? `${from} [${fromModel}]` : from;
    const toPart = toModel ? `${to} [${toModel}]` : to;
    const chan = flow.channel ? ` #${flow.channel}` : '';
    const summary = str(flow.summary);
    return `${fromPart} \u2192 ${toPart} \u00b7 ${str(flow.kind) || 'event'}${chan}${summary ? ` \u2014 ${summary}` : ''}`;
  }

  function taskKey(task) {
    return str(task?.task_id) || str(task?.title);
  }

  function taskDeps(task) {
    if (Array.isArray(task?.depends_on)) {
      return task.depends_on.map((d) => str(d).trim()).filter(Boolean);
    }
    if (typeof task?.contract_json === 'string' && task.contract_json.trim()) {
      try {
        const parsed = JSON.parse(task.contract_json);
        if (Array.isArray(parsed?.depends_on)) {
          return parsed.depends_on.map((d) => str(d).trim()).filter(Boolean);
        }
      } catch {
        // malformed contract JSON is ignored for display purposes
      }
    }
    return [];
  }

  function taskPaths(task) {
    if (Array.isArray(task?.owned_paths)) {
      return task.owned_paths.map((p) => str(p).trim()).filter(Boolean);
    }
    if (typeof task?.contract_json === 'string' && task.contract_json.trim()) {
      try {
        const parsed = JSON.parse(task.contract_json);
        if (Array.isArray(parsed?.owned_paths)) {
          return parsed.owned_paths.map((p) => str(p).trim()).filter(Boolean);
        }
      } catch {
        // malformed contract JSON is ignored for display purposes
      }
    }
    return [];
  }

  /** Layer tasks by depends_on depth. Cycles are broken defensively. */
  function taskLevels(tasks) {
    const list = objArr(tasks);
    const byKey = new Map();
    list.forEach((t, i) => {
      if (t?.task_id) byKey.set(str(t.task_id), i);
      if (t?.title && !byKey.has(str(t.title))) byKey.set(str(t.title), i);
    });
    const levelOf = new Array(list.length).fill(-1);
    const visiting = new Set();
    function visit(i) {
      if (levelOf[i] >= 0) return levelOf[i];
      if (visiting.has(i)) return 0;
      visiting.add(i);
      let max = 0;
      for (const dep of taskDeps(list[i])) {
        const j = byKey.get(dep);
        if (j !== undefined && j !== i) max = Math.max(max, visit(j) + 1);
      }
      visiting.delete(i);
      levelOf[i] = max;
      return max;
    }
    list.forEach((_, i) => visit(i));
    const rowCounter = new Map();
    const cells = list.map((task, i) => {
      const level = levelOf[i];
      const row = rowCounter.get(level) || 0;
      rowCounter.set(level, row + 1);
      return { uid: `c${i}`, index: i, task, level, row };
    });
    const edges = [];
    list.forEach((t, i) => {
      for (const dep of taskDeps(t)) {
        const j = byKey.get(dep);
        if (j !== undefined && j !== i) edges.push({ from: `c${j}`, to: `c${i}`, dep });
      }
    });
    return { cells, edges };
  }

  function taskProgress(tasks) {
    const list = objArr(tasks);
    const done = list.filter((t) => DONE_TASK_STATES.has(str(t?.state))).length;
    return { done, total: list.length };
  }

  function normalizePath(p) {
    return str(p).trim().replace(/^\.\//, '').replace(/\/+$/, '');
  }

  function leaseMatchesPath(leasePath, ownedPath) {
    const a = normalizePath(leasePath);
    const b = normalizePath(ownedPath);
    if (!a || !b) return false;
    return a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`);
  }

  /** Map lease index -> task cell uids whose owned_paths cover the lease path. */
  function leaseLinks(tasks, leases) {
    const links = [];
    objArr(leases).forEach((lease, li) => {
      objArr(tasks).forEach((task, ti) => {
        if (taskPaths(task).some((p) => leaseMatchesPath(lease?.rel_path, p))) {
          links.push({ lease: li, task: `c${ti}` });
        }
      });
    });
    return links;
  }

  function normalizeTeamTag(tag) {
    return str(tag).startsWith('team:') ? str(tag) : '';
  }

  function sortedMembers(members) {
    return [...new Set(arr(members).map(str).filter(Boolean))].sort();
  }

  function groupHasTasks(group) {
    return arr(group.tasks).length > 0 || arr(group.leases).length > 0;
  }

  /**
   * Build hive groups for the Org view.
   * modes: team | tag | channel | goal | workflow
   */
  function buildGroups(graph, deck, mode) {
    const nodes = objArr(graph?.nodes);
    const groups = [];
    const withMembers = (id, title, subtitle, members, extra = {}) => ({
      id,
      kind: mode,
      title,
      subtitle,
      members: sortedMembers(members),
      tasks: [],
      leases: [],
      progress: null,
      state: '',
      ...extra,
    });

    if (mode === 'team' || mode === 'tag') {
      const buckets = new Map();
      const unassigned = [];
      for (const node of nodes) {
        const tags = arr(node.tags).map(str).filter(Boolean);
        const selected = mode === 'team' ? tags.map(normalizeTeamTag).filter(Boolean) : tags;
        if (selected.length === 0) unassigned.push(node.id);
        for (const tag of selected) {
          if (!buckets.has(tag)) buckets.set(tag, []);
          buckets.get(tag).push(node.id);
        }
      }
      for (const tag of [...buckets.keys()].sort()) {
        groups.push(withMembers(`${mode}:${tag}`, tag, mode === 'team' ? 'team' : 'tag', buckets.get(tag)));
      }
      if (unassigned.length > 0) {
        groups.push(withMembers(
          `${mode}:none`,
          mode === 'team' ? 'unassigned' : 'untagged',
          mode === 'team' ? 'no team: tag' : 'no tags',
          unassigned,
        ));
      }
      return groups;
    }

    if (mode === 'channel') {
      const buckets = new Map();
      const channelGroups = objArr(graph?.groups?.channels);
      if (channelGroups.length > 0) {
        for (const g of channelGroups) buckets.set(str(g.name), arr(g.members));
      } else {
        for (const node of nodes) {
          for (const ch of arr(node.channels)) {
            if (!buckets.has(str(ch))) buckets.set(str(ch), []);
            buckets.get(str(ch)).push(node.id);
          }
        }
      }
      const covered = new Set();
      for (const name of [...buckets.keys()].sort()) {
        for (const fp of buckets.get(name)) covered.add(fp);
        groups.push(withMembers(`channel:${name}`, `#${name}`, 'channel', buckets.get(name)));
      }
      const silent = nodes.map((n) => n.id).filter((id) => !covered.has(id));
      if (silent.length > 0) {
        groups.push(withMembers('channel:none', 'no channel', 'not observed on any channel', silent));
      }
      return groups;
    }

    const workflows = objArr(deck?.workflows);
    const deckLeases = objArr(deck?.leases);

    if (mode === 'workflow') {
      for (const wf of workflows) {
        const subtasks = objArr(wf.subtasks);
        const members = [...arr(wf.peers), ...subtasks.map((s) => s.assigned_to).filter(Boolean)];
        const wfLeases = objArr(wf.leases);
        const leases = wfLeases.length > 0
          ? wfLeases
          : deckLeases.filter((l) => subtasks.some((s) => taskPaths(s).some((p) => leaseMatchesPath(l.rel_path, p))));
        groups.push(withMembers(
          `workflow:${str(wf.workflow_id)}`,
          str(wf.goal_title) || str(wf.workflow_id) || 'workflow',
          `${str(wf.mode) || 'workflow'} \u00b7 ${str(wf.state) || 'open'}`,
          members,
          {
            tasks: subtasks,
            leases,
            progress: taskProgress(subtasks),
            state: str(wf.state),
            workflow: wf,
            channel: str(wf.channel),
          },
        ));
      }
      return groups;
    }

    if (mode === 'goal') {
      const seen = new Set();
      const graphGoals = objArr(graph?.groups?.goals);
      const goalRows = graphGoals.length > 0 ? graphGoals : objArr(deck?.goals);
      for (const goal of goalRows) {
        seen.add(str(goal.goal_id));
        const wf = workflows.find((w) => str(w.goal_id) === str(goal.goal_id)
          || (goal.workflow_id && str(w.workflow_id) === str(goal.workflow_id)));
        const subtasks = wf ? objArr(wf.subtasks) : objArr(goal.subtasks);
        const total = Number(goal.subtasks_total);
        const verified = Number(goal.subtasks_verified);
        const progress = Number.isFinite(total) && total > 0 && !wf
          ? { done: Number.isFinite(verified) ? verified : 0, total }
          : taskProgress(subtasks);
        const members = [...arr(goal.members), goal.assigned_to, ...arr(wf?.peers)].filter(Boolean);
        const wfLeases = wf ? objArr(wf.leases) : [];
        const leases = wf
          ? (wfLeases.length > 0
            ? wfLeases
            : deckLeases.filter((l) => subtasks.some((s) => taskPaths(s).some((p) => leaseMatchesPath(l.rel_path, p)))))
          : [];
        groups.push(withMembers(
          `goal:${str(goal.goal_id)}`,
          str(goal.title) || str(goal.goal_id) || 'goal',
          `${str(goal.workflow_mode) || 'goal'} \u00b7 ${str(goal.state) || 'open'}`,
          members,
          { tasks: subtasks, leases, progress, state: str(goal.state), goal, workflow: wf || null },
        ));
      }
      return groups;
    }

    return groups;
  }

  /** Minimal graph synthesized from the deck when no graph snapshot is available. */
  function fallbackGraph(deck) {
    const local = deck?.local_node || {};
    const selfFp = str(local.fingerprint) || str(deck?.device_fp);
    const nodes = [];
    if (selfFp) {
      nodes.push({
        id: selfFp,
        display_name: str(local.display_name) || shortFp(selfFp),
        is_self: true,
        role: local.role || null,
        role_callsign: local.role_callsign || null,
        trust_state: 'self',
        online: !deck?.killed,
        activity_state: str(local.activity_state) || 'waiting',
        tags: arr(local.tags),
        channels: arr(local.channels),
        os_arch: str(local.os_arch),
        transport_path: 'local',
        ai_model: local.ai_model || null,
        ai_provider: local.ai_provider || null,
        adapter: local.adapter || null,
      });
    }
    const edges = [];
    for (const p of objArr(deck?.peers)) {
      const id = str(p.fingerprint);
      if (!id) continue;
      nodes.push({
        id,
        display_name: str(p.display_name) || shortFp(id),
        is_self: false,
        role: p.role || null,
        role_callsign: p.role_callsign || null,
        trust_state: str(p.trust_state),
        online: Boolean(p.online),
        activity_state: str(p.activity_state) || (p.online ? 'waiting' : 'offline'),
        tags: arr(p.tags),
        channels: arr(p.channels),
        os_arch: str(p.os_arch),
        github_username: p.github_username || null,
        transport_path: str(p.transport_path),
        endpoint: p.endpoint || null,
        outbox_pending: Number(p.outbox_pending) || 0,
        active_tasks_count: Number(p.active_tasks_count) || 0,
        active_leases_count: Number(p.active_leases_count) || 0,
        last_seen_at: p.last_seen_at ?? null,
        ai_model: p.ai_model || null,
        ai_provider: p.ai_provider || null,
        adapter: p.adapter || null,
      });
      if (selfFp) {
        edges.push({
          id: `transport:${selfFp}:${id}`,
          kind: 'transport',
          from: selfFp,
          to: id,
          label: str(p.transport_path),
          weight: 1 + (Number(p.outbox_pending) || 0),
          state: p.online ? 'online' : 'offline',
          transport_path: str(p.transport_path),
          ts_ms: Number(p.last_seen_at) || 0,
        });
      }
    }
    return {
      project_id: str(deck?.project_id),
      self_fp: selfFp,
      nodes,
      groups: { channels: [], tags: [], roles: [], goals: [] },
      edges,
      flows: [],
      stats: {},
      tunnel: deck?.tunnel || null,
    };
  }

  function extractSwarmOverview(graph, deck) {
    const ov = graph?.overview && typeof graph.overview === 'object' ? graph.overview : {};
    const stats = graph?.stats && typeof graph.stats === 'object' ? graph.stats : {};
    const nodes = objArr(graph?.nodes);
    const tasks = objArr(deck?.tasks);
    const goals = objArr(deck?.goals);
    const flows = objArr(graph?.flows);
    const tunnel = ov.tunnel_status || graph?.tunnel || deck?.tunnel || null;
    const doneSet = new Set(['verified', 'completed', 'done']);
    const onlineCount = Number.isFinite(Number(ov.online_count))
      ? Number(ov.online_count)
      : (Number.isFinite(Number(stats.online_nodes)) ? Number(stats.online_nodes) : nodes.filter((n) => n.online).length);
    const totalMembers = Number.isFinite(Number(ov.total_members))
      ? Number(ov.total_members)
      : (Number.isFinite(Number(stats.total_nodes)) ? Number(stats.total_nodes) : nodes.length);
    const activeGoals = Number.isFinite(Number(ov.active_goals))
      ? Number(ov.active_goals)
      : goals.filter((g) => !doneSet.has(str(g?.state).toLowerCase())).length;
    const completedTasks = Number.isFinite(Number(ov.completed_tasks))
      ? Number(ov.completed_tasks)
      : tasks.filter((t) => doneSet.has(str(t?.state).toLowerCase())).length;
    const openTasks = Number.isFinite(Number(ov.open_tasks))
      ? Number(ov.open_tasks)
      : tasks.filter((t) => !doneSet.has(str(t?.state).toLowerCase()) && str(t?.state).toLowerCase() !== 'cancelled').length;
    const stalledTasks = Number.isFinite(Number(ov.stalled_tasks))
      ? Number(ov.stalled_tasks)
      : (Number.isFinite(Number(stats.stalled_tasks)) ? Number(stats.stalled_tasks) : tasks.filter((t) => str(t?.state).toLowerCase() === 'blocked').length);
    const flowCount = Number.isFinite(Number(ov.flow_count)) ? Number(ov.flow_count) : flows.length;
    const phase = str(ov.phase || deck?.overview?.phase?.label || '');
    return {
      online_count: onlineCount,
      total_members: totalMembers,
      active_goals: activeGoals,
      open_tasks: openTasks,
      completed_tasks: completedTasks,
      stalled_tasks: stalledTasks,
      flow_count: flowCount,
      phase,
      tunnel_status: tunnel,
    };
  }

  function extractSwarmMembers(graph, deck) {
    const rawMembers = objArr(graph?.members);
    if (rawMembers.length > 0) {
      return rawMembers.map((m) => ({
        fingerprint: str(m.fingerprint || m.id),
        display_name: str(m.display_name) || shortFp(m.fingerprint || m.id) || 'node',
        is_self: Boolean(m.is_self) || str(m.fingerprint || m.id) === str(graph?.self_fp || deck?.device_fp),
        role: str(m.role),
        role_callsign: str(m.role_callsign),
        group: str(m.group),
        tags: arr(m.tags).map(str).filter(Boolean),
        online_state: str(m.online_state || (m.online ? 'online' : 'offline')),
        ai_model: aiModelLabel(m),
        ai_provider: str(m.ai_provider),
        adapter: str(m.adapter),
        transport_kind: str(m.transport_kind || m.transport_path),
        last_seen_ms: m.last_seen_ms ?? m.last_seen_at ?? null,
      }));
    }
    return objArr(graph?.nodes).map((n) => ({
      fingerprint: str(n.id),
      display_name: nodeLabel(n),
      is_self: Boolean(n.is_self),
      role: str(n.role),
        role_callsign: str(n.role_callsign),
      group: '',
      tags: arr(n.tags).map(str).filter(Boolean),
      online_state: n.online ? (str(n.activity_state) || 'online') : 'offline',
      ai_model: aiModelLabel(n),
      ai_provider: str(n.ai_provider),
      adapter: str(n.adapter),
      transport_kind: str(n.transport_path),
      last_seen_ms: n.last_seen_at ?? null,
    }));
  }

  function extractSwarmPlan(graph, deck) {
    const plan = graph?.plan;
    if (Array.isArray(plan)) {
      return objArr(plan).map((g) => ({
        goal_id: str(g.goal_id || g.id),
        title: str(g.title || g.goal_id || 'Goal'),
        mode: str(g.mode || g.workflow_mode || 'teamwork'),
        status: str(g.status || g.state || 'open'),
        subtasks: objArr(g.subtasks),
      }));
    }
    if (plan && typeof plan === 'object' && Array.isArray(plan.goals)) {
      return objArr(plan.goals).map((g) => ({
        goal_id: str(g.goal_id || g.id),
        title: str(g.title || g.goal_id || 'Goal'),
        mode: str(g.mode || g.workflow_mode || 'teamwork'),
        status: str(g.status || g.state || 'open'),
        subtasks: objArr(g.subtasks),
      }));
    }
    const workflows = objArr(deck?.workflows);
    const tasks = objArr(deck?.tasks);
    const goals = objArr(deck?.goals);
    if (goals.length > 0) {
      return goals.map((g) => {
        const wf = workflows.find((w) => str(w.goal_id) === str(g.goal_id) || (g.workflow_id && str(w.workflow_id) === str(g.workflow_id)));
        const subtasks = wf ? objArr(wf.subtasks) : tasks.filter((t) => str(t.goal_id) === str(g.goal_id));
        return {
          goal_id: str(g.goal_id),
          title: str(g.title || g.goal_id || 'Goal'),
          mode: str(g.workflow_mode || wf?.mode || 'teamwork'),
          status: str(g.state || 'open'),
          subtasks,
        };
      });
    }
    if (workflows.length > 0) {
      return workflows.map((wf) => ({
        goal_id: str(wf.goal_id || wf.workflow_id),
        title: str(wf.goal_title || wf.workflow_id || 'Workflow'),
        mode: str(wf.mode || 'teamwork'),
        status: str(wf.state || 'open'),
        subtasks: objArr(wf.subtasks),
      }));
    }
    if (tasks.length > 0) {
      return [{
        goal_id: str(graph?.project_id || deck?.project_id || 'default'),
        title: 'Project Tasks',
        mode: 'teamwork',
        status: 'active',
        subtasks: tasks,
      }];
    }
    return [];
  }

  function extractSwarmProjects(graph, deck) {
    const rawGraph = objArr(graph?.projects);
    const rawDeck = objArr(deck?.projects);
    const raw = rawGraph.length > 0 ? rawGraph : rawDeck;
    const activePid = str(graph?.project_id || deck?.project_id || 'default');
    if (raw.length === 0 && activePid) {
      return [{
        project_id: activePid,
        name: activePid,
        root_hint: str(deck?.local_node?.workspace_root),
        is_active: true,
        peer_count: objArr(deck?.peers).length,
        task_count: objArr(deck?.tasks).length,
        goal_count: objArr(deck?.goals).length,
      }];
    }
    return raw.map((p) => ({
      project_id: str(p.project_id || p.id),
      name: str(p.name || p.project_id || p.id || 'project'),
      root_hint: str(p.root_hint || p.workspace_root || ''),
      is_active: p.is_active !== undefined ? Boolean(p.is_active) : str(p.project_id || p.id) === activePid,
      peer_count: Number(p.peer_count) || 0,
      task_count: Number(p.task_count) || 0,
      goal_count: Number(p.goal_count) || 0,
    }));
  }

  function extractSwarmConversations(graph, deck) {
    const rawConvs = objArr(graph?.conversations);
    if (rawConvs.length > 0) {
      return rawConvs.map((c) => ({
        ...c,
        recent_messages: objArr(c.recent_messages),
      }));
    }
    const msgs = objArr(deck?.board_messages);
    if (msgs.length === 0) return [];
    const byChan = new Map();
    for (const m of msgs) {
      const rawChan = str(m.channel || m.channel_id || 'general');
      const chan = rawChan.includes(':') ? rawChan.split(':').slice(1).join(':') : rawChan;
      if (!byChan.has(chan)) {
        byChan.set(chan, { channel: chan, message_count: 0, last_ts_ms: 0, participants: new Set(), recent_messages: [] });
      }
      const entry = byChan.get(chan);
      entry.message_count += 1;
      const ts = Number(m.created_at || m.received_at || m.ts_ms) || 0;
      entry.last_ts_ms = Math.max(entry.last_ts_ms, ts);
      const fp = str(m.author_fp);
      if (fp) entry.participants.add(fp);
      let preview = str(m.text);
      if (!preview && typeof m.body === 'string') {
        try {
          const parsed = JSON.parse(m.body);
          preview = str(parsed?.text || parsed?.title || m.body);
        } catch {
          preview = m.body;
        }
      }
      entry.recent_messages.push({
        seq: m.seq ?? null,
        author_fp: fp,
        author_name: str(m.author_name || shortFp(fp) || 'peer'),
        author_model: str(m.author_model || ''),
        body_preview: truncate(preview, 200),
        markers: arr(m.markers),
        ts_ms: ts,
      });
    }
    return [...byChan.values()].map((c) => ({
      ...c,
      participants: [...c.participants],
    }));
  }

  const hiveLogic = {
    edgeCategory,
    filterEdges,
    aggregateEdges,
    edgeEvidence,
    computeLayout,
    curvedGeometry,
    sortFlows,
    replayCutoff,
    describeFlow,
    aiModelLabel,
    taskLevels,
    taskProgress,
    leaseLinks,
    leaseMatchesPath,
    buildGroups,
    fallbackGraph,
    extractSwarmOverview,
    extractSwarmMembers,
    extractSwarmPlan,
    extractSwarmProjects,
    extractSwarmConversations,
    formatAgo,
    shortFp,
  };
  if (typeof globalThis !== 'undefined') {
    globalThis.__PEER_HIVE__ = hiveLogic;
  }

  if (typeof document === 'undefined' || typeof window === 'undefined') {
    return;
  }

  // ---------------------------------------------------------------------------
  // DOM helpers
  // ---------------------------------------------------------------------------

  const $ = (id) => document.getElementById(id);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function emptyState(text) {
    return el('div', 'empty-state', text);
  }

  function pill(text, kind, title) {
    const p = el('span', `tag-pill kind-${kind || 'custom'}`, text);
    if (title) p.title = title;
    return p;
  }

  function makeActivatable(node, handler) {
    node.addEventListener('click', handler);
    node.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        if (typeof ev.preventDefault === 'function') ev.preventDefault();
        handler(ev);
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Controller
  // ---------------------------------------------------------------------------

  function mount(options = {}) {
    const isActive = typeof options.isActive === 'function' ? options.isActive : () => true;

    const state = {
      view: 'comms',
      group: 'team',
      deck: null,
      graph: null,
      flows: [],
      filters: { atAll: true, task: true, boost: true, git: true, transport: true },
      convFilter: { node: '', channel: '' },
      replay: { index: null, playing: false, speed: 1, timer: 0 },
      selection: null,
      seenFlowIds: new Set(),
      primed: false,
      pendingPulses: [],
      lastSig: '',
    };

    function nodesById() {
      const map = new Map();
      for (const n of objArr(state.graph?.nodes)) {
        if (n.id !== undefined && n.id !== null) map.set(n.id, n);
      }
      return map;
    }

    function nameOf(fp) {
      const n = nodesById().get(fp);
      return n ? nodeLabel(n) : shortFp(fp);
    }

    // ---- comms view -------------------------------------------------------

    function appendMarkers(svg) {
      const defs = svgEl('defs');
      for (const cat of Object.keys(CATEGORY_LANE)) {
        const marker = svgEl('marker', {
          id: `arrow-${cat}`,
          viewBox: '0 0 10 10',
          refX: '9',
          refY: '5',
          markerWidth: '7',
          markerHeight: '7',
          orient: 'auto-start-reverse',
        });
        marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', class: `arrow arrow-${cat}` }));
        defs.appendChild(marker);
      }
      svg.appendChild(defs);
    }

    function currentFlow() {
      const idx = state.replay.index;
      if (idx === null || idx <= 0) return null;
      return state.flows[Math.min(idx, state.flows.length) - 1] || null;
    }

    function pulseOn(layer, positions, fromFp, toFp, category) {
      const from = positions.get(fromFp);
      const targets = toFp
        ? [positions.get(toFp)].filter(Boolean)
        : [...positions.entries()].filter(([fp]) => fp !== fromFp).map(([, p]) => p);
      if (!from) return;
      for (const to of targets) {
        const dot = svgEl('circle', { r: 5, class: `pulse pulse-${category || 'comms'}`, cx: from.x, cy: from.y });
        const path = `M ${from.x} ${from.y} L ${to.x} ${to.y}`;
        dot.appendChild(svgEl('animateMotion', { dur: '1.1s', repeatCount: '1', path, fill: 'freeze' }));
        layer.appendChild(dot);
        setTimeout(() => dot.remove(), 1400);
      }
    }

    function renderComms() {
      const canvas = $('graph-comms-canvas');
      if (!canvas) return;
      const graph = state.graph;
      const nodes = objArr(graph?.nodes);
      if (nodes.length === 0) {
        canvas.replaceChildren(emptyState('No nodes yet. Pair a peer to see the network graph.'));
        updateReplayControls();
        return;
      }

      const selfId = str(graph.self_fp) || str(nodes.find((n) => n.is_self)?.id);
      const positions = computeLayout(nodes, selfId);
      const cutoff = replayCutoff(state.flows, state.replay.index);
      const aggregated = aggregateEdges(filterEdges(graph.edges, state.filters, cutoff));
      const active = currentFlow();

      const svg = svgEl('svg', {
        viewBox: `0 0 ${VIEW_W} ${VIEW_H}`,
        class: 'graph-svg',
        role: 'img',
        'aria-label': 'Network and communication graph',
        preserveAspectRatio: 'xMidYMid meet',
      });
      appendMarkers(svg);

      const edgeLayer = svgEl('g', { class: 'edge-layer' });
      const labelLayer = svgEl('g', { class: 'edge-label-layer' });
      for (const agg of aggregated) {
        const p1 = positions.get(agg.from);
        const p2 = positions.get(agg.to);
        if (!p1 || !p2) continue;
        const geo = agg.from === agg.to
          ? selfLoopGeometry(p1, NODE_R)
          : curvedGeometry(p1, p2, NODE_R, agg.category === 'transport' ? 0.25 : 1 + (CATEGORY_LANE[agg.category] ?? 1) * 0.5);
        const evidence = edgeEvidence(agg, selfId);
        const offline = evidence.kind === 'link-offline';
        const width = Math.min(6, 1.2 + Math.sqrt(agg.count) * 0.9);
        const path = svgEl('path', {
          d: geo.d,
          class: `gedge edge-${agg.category} evidence-${evidence.kind}${offline ? ' offline' : ''}${agg.kinds.includes('broadcast') ? ' broadcast' : ''}`,
          'stroke-width': width,
          fill: 'none',
          ...(evidence.directional ? { 'marker-end': `url(#arrow-${agg.category})` } : {}),
          'data-edge-kind': agg.kinds.join(','),
          'data-edge-evidence': evidence.kind,
        });
        path.appendChild(svgEl(
          'title',
          null,
          `${agg.kinds.join('/')}: ${nameOf(agg.from)} ${evidence.directional ? '\u2192' : '\u2014'} ${nameOf(agg.to)} · ${evidence.caption || 'activity'}${agg.transport_path ? ` (${agg.transport_path})` : ''}`,
        ));
        edgeLayer.appendChild(path);
        const caption = evidence.caption || (agg.count > 1 ? `\u00d7${agg.count}` : '');
        if (caption) {
          labelLayer.appendChild(svgEl('text', {
            x: geo.mid.x,
            y: geo.mid.y - 3,
            class: 'edge-label',
            'text-anchor': 'middle',
          }, caption));
        }
      }
      svg.appendChild(edgeLayer);

      if (active) {
        const toList = active.to_fp ? [active.to_fp] : nodes.map((n) => n.id).filter((id) => id !== active.from_fp);
        for (const toFp of toList) {
          const p1 = positions.get(active.from_fp);
          const p2 = positions.get(toFp);
          if (!p1 || !p2 || active.from_fp === toFp) continue;
          const geo = curvedGeometry(p1, p2, NODE_R, 0.4);
          edgeLayer.appendChild(svgEl('path', {
            d: geo.d,
            class: 'gedge edge-active',
            fill: 'none',
            'stroke-width': 3.5,
            'marker-end': 'url(#arrow-comms)',
          }));
          labelLayer.appendChild(svgEl('text', {
            x: geo.mid.x,
            y: geo.mid.y - 6,
            class: 'edge-label',
            'text-anchor': 'middle',
          }, `${nameOf(active.from_fp)} \u2192 ${nameOf(toFp)}`));
        }
      }
      svg.appendChild(labelLayer);

      const nodeLayer = svgEl('g', { class: 'node-layer' });
      const activeFrom = active ? active.from_fp : '';
      for (const node of nodes) {
        const p = positions.get(node.id);
        if (!p) continue;
        nodeLayer.appendChild(buildSvgNode(node, p, node.id === activeFrom));
      }
      svg.appendChild(nodeLayer);

      const pulseLayer = svgEl('g', { class: 'pulse-layer' });
      svg.appendChild(pulseLayer);

      canvas.replaceChildren(svg);

      const pending = state.pendingPulses;
      state.pendingPulses = [];
      for (const flow of pending.slice(0, 6)) {
        pulseOn(pulseLayer, positions, flow.from_fp, flow.to_fp, 'comms');
      }
      if (active) pulseOn(pulseLayer, positions, active.from_fp, active.to_fp, 'comms');

      updateReplayControls();
    }

    function buildSvgNode(node, p, isActiveSender) {
      const classes = ['gnode'];
      if (node.is_self) classes.push('self');
      classes.push(node.online ? 'online' : 'offline');
      classes.push(`act-${str(node.activity_state) || 'waiting'}`);
      if (node.stalled) classes.push('stalled');
      if (isActiveSender) classes.push('sending');
      if (state.selection?.type === 'node' && state.selection.id === node.id) classes.push('selected');
      const name = nodeLabel(node);
      const g = svgEl('g', {
        class: classes.join(' '),
        transform: `translate(${Math.round(p.x * 10) / 10} ${Math.round(p.y * 10) / 10})`,
        'data-fp': node.id,
        'data-node-id': node.id,
        tabindex: '0',
        role: 'button',
        'aria-label': `${name} ${node.id}`,
      });
      g.appendChild(svgEl('circle', { r: NODE_R + 5, class: 'node-halo' }));
      g.appendChild(svgEl('circle', { r: NODE_R, class: 'node-body' }));
      g.appendChild(svgEl('text', { y: 4, 'text-anchor': 'middle', class: 'node-initial' }, name.slice(0, 2).toUpperCase()));
      g.appendChild(svgEl('text', { y: NODE_R + 16, 'text-anchor': 'middle', class: 'node-name' }, name));
      g.appendChild(svgEl('text', { y: NODE_R + 29, 'text-anchor': 'middle', class: 'node-fp' }, shortFp(node.id)));
      const modelText = aiModelLabel(node);
      g.appendChild(svgEl('text', { y: NODE_R + 41, 'text-anchor': 'middle', class: 'node-model' }, truncate(modelText, 22)));
      const tags = arr(node.tags).map(str).filter(Boolean);
      if (tags.length > 0) {
        const shown = tags.slice(0, 3).map((t) => `#${t}`).join(' ');
        const extra = tags.length > 3 ? ` +${tags.length - 3}` : '';
        g.appendChild(svgEl('text', { y: NODE_R + 54, 'text-anchor': 'middle', class: 'node-tags' }, `${shown}${extra}`));
      }
      const outbox = Number(node.outbox_pending) || 0;
      if (outbox > 0) {
        const badge = svgEl('g', { class: 'node-outbox', transform: `translate(${NODE_R - 4} ${-NODE_R + 4})` });
        badge.appendChild(svgEl('circle', { r: 9 }));
        badge.appendChild(svgEl('text', { y: 3, 'text-anchor': 'middle' }, String(outbox)));
        g.appendChild(badge);
      }
      g.appendChild(svgEl('title', null, `${name} \u00b7 ${modelText} \u00b7 ${node.trust_state || ''} \u00b7 ${node.activity_state || ''}`));
      makeActivatable(g, () => inspect({ type: 'node', id: node.id }));
      return g;
    }

    // ---- replay controls --------------------------------------------------

    function replayTotal() {
      return state.flows.length;
    }

    function updateReplayControls() {
      const total = replayTotal();
      const scrubber = $('replay-scrubber');
      const position = $('replay-position');
      const caption = $('replay-caption');
      const playBtn = $('replay-play');
      const idx = state.replay.index;
      if (scrubber) {
        scrubber.max = String(total);
        scrubber.value = String(idx === null ? total : Math.min(idx, total));
        scrubber.disabled = total === 0;
      }
      if (playBtn) {
        playBtn.textContent = state.replay.playing ? 'Pause' : 'Play';
        playBtn.setAttribute('aria-pressed', state.replay.playing ? 'true' : 'false');
        playBtn.disabled = total === 0;
      }
      if (position) {
        position.textContent = idx === null ? `live \u00b7 ${total} events` : `${Math.min(idx, total)}/${total}`;
      }
      if (caption) {
        if (total === 0) {
          caption.textContent = 'No flow events yet.';
        } else if (idx === null) {
          caption.textContent = `Live \u00b7 latest: ${describeFlow(state.flows[total - 1])}`;
        } else if (idx <= 0) {
          caption.textContent = 'Start of timeline (before the first event).';
        } else {
          const flow = state.flows[Math.min(idx, total) - 1];
          const when = flow && Number(flow.ts_ms) > 0 ? ` \u00b7 ${new Date(Number(flow.ts_ms)).toLocaleTimeString()}` : '';
          caption.textContent = `Step ${Math.min(idx, total)}/${total} \u00b7 ${describeFlow(flow)}${when}`;
        }
      }
    }

    function stopPlayback() {
      state.replay.playing = false;
      clearTimeout(state.replay.timer);
      state.replay.timer = 0;
    }

    function setReplayIndex(next) {
      const total = replayTotal();
      if (next === null || next >= total) {
        state.replay.index = null;
        stopPlayback();
      } else {
        state.replay.index = Math.max(0, next);
      }
      renderComms();
    }

    function schedulePlaybackStep() {
      clearTimeout(state.replay.timer);
      if (!state.replay.playing) return;
      const delay = Math.max(120, 1000 / (state.replay.speed || 1));
      state.replay.timer = setTimeout(() => {
        if (!state.replay.playing) return;
        const current = state.replay.index === null ? 0 : state.replay.index;
        if (current + 1 >= replayTotal()) {
          stopPlayback();
          setReplayIndex(null);
          return;
        }
        setReplayIndex(current + 1);
        schedulePlaybackStep();
      }, delay);
    }

    function togglePlay() {
      if (replayTotal() === 0) return;
      if (state.replay.playing) {
        stopPlayback();
        renderComms();
        return;
      }
      state.replay.playing = true;
      if (state.replay.index === null) state.replay.index = 0;
      renderComms();
      schedulePlaybackStep();
    }

    // ---- org / hive view --------------------------------------------------

    function buildOrgNode(fp, extraClass) {
      const node = nodesById().get(fp) || { id: fp, display_name: shortFp(fp), tags: [], channels: [] };
      const name = nodeLabel(node);
      const wrap = el('div', `org-node ${node.online ? 'online' : 'offline'}${node.is_self ? ' self' : ''}${extraClass ? ` ${extraClass}` : ''}`);
      wrap.setAttribute('data-fp', fp);
      wrap.setAttribute('data-node-id', fp);
      wrap.setAttribute('role', 'button');
      wrap.setAttribute('tabindex', '0');
      wrap.setAttribute('aria-label', `${name} ${fp}`);
      if (state.selection?.type === 'node' && state.selection.id === fp) wrap.classList.add('selected');
      const head = el('div', 'org-node-head');
      head.appendChild(el('span', `status-dot act-${str(node.activity_state) || 'waiting'}`));
      head.appendChild(el('span', 'org-node-name', name));
      const selfCallsign = node.is_self && document.getElementById('role-callsign-btn')?.textContent;
      const callsign = selfCallsign || globalThis.__PEER_UI_LOGIC__?.displayCallsign?.(node) || '@role(Agent)';
      head.appendChild(el('span', 'badge callsign-badge', callsign));
      if (node.is_self) head.appendChild(el('span', 'badge', 'local'));
      wrap.appendChild(head);
      const meta = el('div', 'org-node-meta');
      meta.appendChild(el('span', 'mono', shortFp(fp)));
      meta.appendChild(pill(aiModelLabel(node), 'model', 'AI model'));
      if (node.role) meta.appendChild(el('span', '', node.role));
      meta.appendChild(el('span', '', str(node.activity_state) || (node.online ? 'online' : 'offline')));
      wrap.appendChild(meta);
      const tags = arr(node.tags).map(str).filter(Boolean);
      if (tags.length > 0) {
        const row = el('div', 'org-node-tags');
        for (const t of tags.slice(0, 4)) row.appendChild(pill(t, 'custom'));
        if (tags.length > 4) row.appendChild(el('span', 'meta-text', `+${tags.length - 4}`));
        wrap.appendChild(row);
      }
      makeActivatable(wrap, () => inspect({ type: 'node', id: fp }));
      return wrap;
    }

    function buildTaskDag(group) {
      const tasks = objArr(group.tasks);
      const leases = objArr(group.leases);
      const { cells, edges } = taskLevels(tasks);
      const links = leaseLinks(tasks, leases);
      const colW = 168;
      const rowH = 58;
      const cellW = 140;
      const cellH = 40;
      const maxLevel = cells.reduce((m, c) => Math.max(m, c.level), 0);
      const rowsPerLevel = new Map();
      for (const c of cells) rowsPerLevel.set(c.level, Math.max(rowsPerLevel.get(c.level) || 0, c.row + 1));
      const taskRows = Math.max(1, ...rowsPerLevel.values());
      const leaseCol = maxLevel + 1;
      const rows = Math.max(taskRows, leases.length, 1);
      const width = (leases.length > 0 ? leaseCol + 1 : maxLevel + 1) * colW + 16;
      const height = rows * rowH + 16;
      const svg = svgEl('svg', {
        viewBox: `0 0 ${width} ${height}`,
        class: 'hive-dag',
        role: 'img',
        'aria-label': 'Task dependency graph',
        preserveAspectRatio: 'xMinYMin meet',
      });
      const defs = svgEl('defs');
      const marker = svgEl('marker', {
        id: `dag-arrow-${group.id.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
        viewBox: '0 0 10 10',
        refX: '9',
        refY: '5',
        markerWidth: '7',
        markerHeight: '7',
        orient: 'auto',
      });
      marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', class: 'arrow arrow-dep' }));
      defs.appendChild(marker);
      svg.appendChild(defs);
      const markerRef = `url(#dag-arrow-${group.id.replace(/[^a-zA-Z0-9_-]/g, '_')})`;

      const cellPos = new Map();
      for (const c of cells) {
        cellPos.set(c.uid, { x: 8 + c.level * colW, y: 8 + c.row * rowH });
      }

      for (const e of edges) {
        const a = cellPos.get(e.from);
        const b = cellPos.get(e.to);
        if (!a || !b) continue;
        const sx = a.x + cellW;
        const sy = a.y + cellH / 2;
        const ex = b.x;
        const ey = b.y + cellH / 2;
        const mx = (sx + ex) / 2;
        const dep = svgEl('path', {
          d: `M ${sx} ${sy} C ${mx} ${sy} ${mx} ${ey} ${ex - 2} ${ey}`,
          class: 'dag-edge dep-link',
          fill: 'none',
          'marker-end': markerRef,
        });
        dep.appendChild(svgEl('title', null, `depends_on: ${e.dep}`));
        svg.appendChild(dep);
      }

      leases.forEach((lease, li) => {
        const x = 8 + leaseCol * colW;
        const y = 8 + li * rowH + 6;
        for (const link of links.filter((l) => l.lease === li)) {
          const target = cellPos.get(link.task);
          if (!target) continue;
          svg.appendChild(svgEl('line', {
            x1: x,
            y1: y + 14,
            x2: target.x + cellW,
            y2: target.y + cellH / 2,
            class: 'dag-edge lease-link',
          }));
        }
      });

      for (const c of cells) {
        const pos = cellPos.get(c.uid);
        const t = c.task;
        const g = svgEl('g', {
          class: `dag-cell state-${str(t.state) || 'proposed'}`,
          transform: `translate(${pos.x} ${pos.y})`,
          'data-task-id': taskKey(t),
          tabindex: '0',
          role: 'button',
          'aria-label': `task ${str(t.title) || taskKey(t)} ${str(t.state)}`,
        });
        g.appendChild(svgEl('rect', { width: cellW, height: cellH, rx: 8, class: 'dag-rect' }));
        g.appendChild(svgEl('text', { x: 8, y: 17, class: 'dag-title' }, truncate(str(t.title) || taskKey(t) || 'task', 20)));
        g.appendChild(svgEl('text', { x: 8, y: 32, class: 'dag-state' }, str(t.state) || 'proposed'));
        g.appendChild(svgEl('title', null, str(t.title) || taskKey(t)));
        makeActivatable(g, () => inspect({ type: 'task', id: taskKey(t), group: group.id }));
        svg.appendChild(g);
      }

      leases.forEach((lease, li) => {
        const x = 8 + leaseCol * colW;
        const y = 8 + li * rowH + 6;
        const g = svgEl('g', {
          class: 'dag-lease',
          transform: `translate(${x} ${y})`,
          'data-lease-path': str(lease.rel_path),
          tabindex: '0',
          role: 'button',
          'aria-label': `lease ${str(lease.rel_path)}`,
        });
        g.appendChild(svgEl('rect', { width: cellW, height: 28, rx: 6, class: 'dag-rect lease-rect' }));
        g.appendChild(svgEl('text', { x: 8, y: 18, class: 'dag-title mono' }, truncate(str(lease.rel_path), 20)));
        g.appendChild(svgEl('title', null, `lease ${str(lease.rel_path)}`));
        makeActivatable(g, () => inspect({ type: 'lease', id: str(lease.rel_path), holder: str(lease.holder_fp) }));
        svg.appendChild(g);
      });
      return svg;
    }

    function buildLeaseList(group) {
      const list = el('div', 'org-leases');
      for (const lease of objArr(group.leases)) {
        const row = el('div', 'org-lease');
        row.setAttribute('data-lease-path', str(lease.rel_path));
        row.setAttribute('role', 'button');
        row.setAttribute('tabindex', '0');
        row.appendChild(el('span', 'mono', str(lease.rel_path)));
        const holder = str(lease.holder_fp);
        row.appendChild(el('span', 'meta-text', ` lease \u00b7 ${nameOf(holder)}`));
        makeActivatable(row, () => inspect({ type: 'lease', id: str(lease.rel_path), holder }));
        list.appendChild(row);
      }
      return list;
    }

    function renderOrg() {
      const host = $('hive-groups');
      if (!host) return;
      const groups = buildGroups(state.graph, state.deck, state.group);
      if (groups.length === 0) {
        const hints = {
          goal: 'No goals recorded yet. Start one from the Workflow tab.',
          workflow: 'No workflows recorded yet. Start one from the Workflow tab.',
        };
        host.replaceChildren(emptyState(hints[state.group] || 'No members to group yet.'));
        return;
      }
      const frag = document.createDocumentFragment();
      for (const group of groups) {
        const section = el('section', 'hive-group');
        section.setAttribute('data-group-id', group.id);
        section.setAttribute('data-group-kind', group.kind);
        const head = el('div', 'hive-group-head');
        head.setAttribute('role', 'button');
        head.setAttribute('tabindex', '0');
        head.setAttribute('aria-label', `group ${group.title}`);
        head.appendChild(el('span', 'hive-group-title', group.title));
        head.appendChild(el('span', 'badge', `${group.members.length} members`));
        if (group.subtitle) head.appendChild(el('span', 'meta-text', group.subtitle));
        makeActivatable(head, () => inspect({ type: 'group', id: group.id }));
        section.appendChild(head);

        if (group.progress && group.progress.total > 0) {
          const pct = Math.round((group.progress.done / group.progress.total) * 100);
          const bar = el('div', 'progress');
          bar.setAttribute('role', 'progressbar');
          bar.setAttribute('aria-valuemin', '0');
          bar.setAttribute('aria-valuemax', '100');
          bar.setAttribute('aria-valuenow', String(pct));
          const fill = el('div', 'progress-fill');
          fill.style.width = `${pct}%`;
          bar.appendChild(fill);
          section.appendChild(bar);
          section.appendChild(el('div', 'meta-text', `${group.progress.done}/${group.progress.total} verified (${pct}%)`));
        }

        if (group.members.length > 0) {
          const members = el('div', 'org-members');
          for (const fp of group.members) members.appendChild(buildOrgNode(fp));
          section.appendChild(members);
        } else {
          section.appendChild(el('div', 'meta-text', 'No members assigned yet.'));
        }

        if (objArr(group.tasks).length > 0) section.appendChild(buildTaskDag(group));
        if (objArr(group.leases).length > 0) section.appendChild(buildLeaseList(group));
        frag.appendChild(section);
      }
      host.replaceChildren(frag);
    }

    // ---- drawer -----------------------------------------------------------

    function detailList(rows) {
      const dl = el('dl', 'drawer-dl');
      for (const [label, value] of rows) {
        if (value === undefined || value === null || value === '') continue;
        dl.appendChild(el('dt', '', label));
        const dd = el('dd', '');
        if (value && typeof value === 'object' && value.nodeType) {
          dd.appendChild(value);
        } else {
          dd.textContent = String(value);
        }
        dl.appendChild(dd);
      }
      return dl;
    }

    function tagRow(tags) {
      const list = arr(tags).map(str).filter(Boolean);
      if (list.length === 0) return null;
      const row = el('span', 'tag-row');
      for (const t of list) row.appendChild(pill(t, 'custom'));
      return row;
    }

    function edgeSummaryFor(fp) {
      const counts = { sent: 0, received: 0 };
      for (const e of objArr(state.graph?.edges)) {
        if (edgeCategory(e.kind) === 'transport') continue;
        if (e.from === fp) counts.sent += 1;
        if (e.to === fp && e.from !== fp) counts.received += 1;
      }
      return `${counts.sent} outbound \u00b7 ${counts.received} inbound`;
    }

    function drawerForNode(fp) {
      const node = nodesById().get(fp);
      if (!node) return null;
      const peer = objArr(state.deck?.peers).find((p) => p.fingerprint === fp);
      const rows = [
        ['Fingerprint', node.id],
        ['AI Model', aiModelLabel(node)],
        ['AI Provider', node.ai_provider],
        ['Adapter', node.adapter],
        ['Role', node.role || (node.is_self ? 'local' : '')],
        ['Trust', node.trust_state],
        ['Activity', `${str(node.activity_state) || 'waiting'}${node.online ? ' \u00b7 online' : ' \u00b7 offline'}${node.stalled ? ' \u00b7 stalled' : ''}`],
        ['Host', node.os_arch],
        ['GitHub', node.github_username ? `@${node.github_username}` : ''],
        ['Transport', node.transport_path],
        ['Endpoint', node.endpoint],
        ['Outbox', Number(node.outbox_pending) > 0 ? `${node.outbox_pending} queued` : ''],
        ['Active tasks', String(Number(node.active_tasks_count) || 0)],
        ['Active leases', String(Number(node.active_leases_count) || 0)],
        ['Last seen', node.is_self ? 'this machine' : formatAgo(node.last_seen_at)],
        ['Channels', arr(node.channels).map((c) => `#${c}`).join(' ')],
        ['Comms', edgeSummaryFor(fp)],
        ['Tags', tagRow(node.tags)],
      ];
      if (peer) {
        rows.push(['Self tags', tagRow(peer.self_tags)]);
        rows.push(['Local tags', tagRow(peer.local_tags)]);
      }
      const held = objArr(state.deck?.leases).filter((l) => l.holder_fp === fp).map((l) => str(l.rel_path));
      if (held.length > 0) rows.push(['Held leases', held.join(', ')]);
      return { title: nodeLabel(node), body: detailList(rows) };
    }

    function findGroup(groupId) {
      for (const mode of ['team', 'tag', 'channel', 'goal', 'workflow']) {
        const g = buildGroups(state.graph, state.deck, mode).find((x) => x.id === groupId);
        if (g) return g;
      }
      return null;
    }

    function drawerForGroup(groupId) {
      const group = findGroup(groupId);
      if (!group) return null;
      const rows = [
        ['Group', group.title],
        ['Kind', group.kind],
        ['Summary', group.subtitle],
        ['Members', group.members.map(nameOf).join(', ')],
        ['Progress', group.progress && group.progress.total > 0 ? `${group.progress.done}/${group.progress.total} verified` : ''],
        ['State', group.state],
        ['Tasks', objArr(group.tasks).length > 0 ? String(objArr(group.tasks).length) : ''],
        ['Leases', objArr(group.leases).length > 0 ? objArr(group.leases).map((l) => str(l.rel_path)).join(', ') : ''],
        ['Workflow', group.workflow ? str(group.workflow.workflow_id) : ''],
        ['Channel', group.channel ? `#${group.channel}` : ''],
      ];
      return { title: group.title, body: detailList(rows) };
    }

    function findTask(sel) {
      const pools = [];
      if (sel.group) {
        const g = findGroup(sel.group);
        if (g) pools.push(objArr(g.tasks));
      }
      pools.push(objArr(state.deck?.tasks));
      for (const wf of objArr(state.deck?.workflows)) pools.push(objArr(wf.subtasks));
      for (const pool of pools) {
        const t = pool.find((x) => taskKey(x) === sel.id);
        if (t) return t;
      }
      return null;
    }

    function drawerForTask(sel) {
      const task = findTask(sel);
      if (!task) return null;
      const assignee = str(task.assigned_to) || str(task.assignee_fp);
      const rows = [
        ['Task', taskKey(task)],
        ['State', task.state],
        ['Assignee', assignee ? `${nameOf(assignee)} (${assignee})` : ''],
        ['Depends on', taskDeps(task).join(', ')],
        ['Owned paths', taskPaths(task).join(', ')],
        ['Evidence', task.evidence],
        ['Acceptance', arr(task.acceptance).join('; ')],
      ];
      return { title: str(task.title) || taskKey(task), body: detailList(rows) };
    }

    function drawerForLease(sel) {
      const lease = objArr(state.deck?.leases).find((l) => str(l.rel_path) === sel.id && (!sel.holder || l.holder_fp === sel.holder))
        || objArr(state.deck?.workflows).flatMap((w) => objArr(w.leases)).find((l) => str(l.rel_path) === sel.id);
      if (!lease) return null;
      const holder = str(lease.holder_fp);
      const rows = [
        ['Path', str(lease.rel_path)],
        ['Holder', holder ? `${nameOf(holder)} (${holder})` : ''],
        ['Expires', Number.isFinite(Number(lease.expires_at)) && Number(lease.expires_at) > 0 ? new Date(Number(lease.expires_at)).toLocaleTimeString() : ''],
        ['Project', lease.project_id],
      ];
      return { title: str(lease.rel_path), body: detailList(rows) };
    }

    function renderDrawer() {
      const title = $('drawer-title');
      const body = $('drawer-body');
      if (!title || !body) return;
      let content = null;
      const sel = state.selection;
      if (sel) {
        if (sel.type === 'node') content = drawerForNode(sel.id);
        else if (sel.type === 'group') content = drawerForGroup(sel.id);
        else if (sel.type === 'task') content = drawerForTask(sel);
        else if (sel.type === 'lease') content = drawerForLease(sel);
      }
      if (!content) {
        title.textContent = 'Details';
        body.replaceChildren(emptyState(sel
          ? 'The selected item is no longer present.'
          : 'Select a node, group, task or lease to inspect it.'));
        return;
      }
      title.textContent = content.title;
      body.replaceChildren(content.body);
    }

    function inspect(selection) {
      state.selection = selection;
      renderDrawer();
      markSelection();
      const drawer = $('graph-drawer');
      if (drawer && typeof drawer.focus === 'function') drawer.focus();
    }

    function markSelection() {
      const sel = state.selection;
      for (const node of document.querySelectorAll('#tab-graph [data-fp]')) {
        node.classList.toggle('selected', Boolean(sel && sel.type === 'node' && node.getAttribute('data-fp') === sel.id));
      }
    }

    // ---- swarm inspector sub-views (overview, plan, members, projects, conversations) ----

    function statCard(label, value) {
      const card = el('div', 'stat-card');
      card.appendChild(el('div', 'field-label', label));
      card.appendChild(el('div', 'stat-value', String(value)));
      return card;
    }

    function renderOverview() {
      const host = $('swarm-overview-content');
      if (!host) return;
      const ov = extractSwarmOverview(state.graph, state.deck);
      const frag = document.createDocumentFragment();

      const grid = el('div', 'stat-grid');
      grid.appendChild(statCard('Nodes Online', `${ov.online_count} / ${ov.total_members}`));
      grid.appendChild(statCard('Active Goals', ov.active_goals));
      grid.appendChild(statCard('Open Tasks', ov.open_tasks));
      grid.appendChild(statCard('Completed', ov.completed_tasks));
      grid.appendChild(statCard('Stalled', ov.stalled_tasks));
      grid.appendChild(statCard('Message Flows', ov.flow_count));
      frag.appendChild(grid);

      if (ov.phase) {
        const phaseCard = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', 'Active Workflow Phase'));
        head.appendChild(el('span', 'badge active', ov.phase));
        phaseCard.appendChild(head);
        frag.appendChild(phaseCard);
      }

      const tunnel = ov.tunnel_status;
      const tunnelCard = el('article', 'card');
      const tHead = el('div', 'card-head');
      tHead.appendChild(el('div', 'card-title', 'Tunnel Publishing'));
      const tStatus = str(tunnel?.status || (tunnel?.enabled ? 'active' : 'stopped'));
      const tBadgeCls = (tunnel?.enabled && (tStatus === 'active' || tStatus === 'degraded')) ? 'ok' : (tStatus === 'error' ? 'error' : '');
      tHead.appendChild(el('span', `badge ${tBadgeCls}`, tStatus));
      tunnelCard.appendChild(tHead);
      const tMeta = el('div', 'card-meta');
      if (tunnel?.provider) tMeta.appendChild(el('span', 'badge', str(tunnel.provider)));
      if (tunnel?.mode) tMeta.appendChild(el('span', 'badge', str(tunnel.mode)));
      if (tunnel?.effective_url) tMeta.appendChild(el('span', 'mono', str(tunnel.effective_url)));
      if (!tunnel?.effective_url) tMeta.appendChild(el('span', '', 'No external tunnel URL active'));
      tunnelCard.appendChild(tMeta);
      frag.appendChild(tunnelCard);

      const flowCard = el('article', 'card');
      flowCard.appendChild(el('div', 'card-title', 'Directional Node Flows'));
      const recentFlows = [...state.flows].slice(-8).reverse();
      if (recentFlows.length === 0) {
        flowCard.appendChild(el('div', 'card-body', 'No node-to-node flows recorded yet.'));
      } else {
        const list = el('div', 'stack');
        for (const f of recentFlows) {
          const row = el('div', 'flow-row');
          const fromText = `${str(f.from_name) || shortFp(f.from_fp) || 'node'}${f.from_model ? ` (${f.from_model})` : ''}`;
          const toText = `${str(f.to_name) || shortFp(f.to_fp) || 'all'}${f.to_model ? ` (${f.to_model})` : ''}`;
          row.appendChild(el('span', 'mono', `${fromText} \u2192 ${toText}`));
          row.appendChild(el('span', 'badge', str(f.kind || 'event')));
          if (f.channel) row.appendChild(el('span', 'badge mono', `#${f.channel}`));
          if (f.summary) row.appendChild(el('span', 'meta-text', f.summary));
          list.appendChild(row);
        }
        flowCard.appendChild(list);
      }
      frag.appendChild(flowCard);

      host.replaceChildren(frag);
    }

    function renderPlan() {
      const host = $('swarm-plan-content');
      if (!host) return;
      const goals = extractSwarmPlan(state.graph, state.deck);
      if (goals.length === 0) {
        host.replaceChildren(emptyState('No goals or plan tasks recorded yet.'));
        return;
      }
      const byId = nodesById();
      const frag = document.createDocumentFragment();
      for (const g of goals) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', g.title));
        head.appendChild(el('span', `badge ${g.status}`, `${g.mode || 'teamwork'} \u00b7 ${g.status || 'open'}`));
        card.appendChild(head);
        const meta = el('div', 'card-meta');
        const subtasks = objArr(g.subtasks);
        if (g.goal_id) meta.appendChild(el('span', 'mono', g.goal_id));
        meta.appendChild(el('span', '', `${subtasks.length} subtasks`));
        card.appendChild(meta);

        if (subtasks.length > 0) {
          const dag = el('div', 'dag-list');
          for (const st of subtasks) {
            const node = el('div', 'dag-node');
            const row = el('div', 'dag-row');
            const tTitle = str(st.title || st.task_id || 'Subtask');
            row.appendChild(el('span', 'card-title', tTitle));
            const stState = str(st.status || st.state || 'proposed');
            row.appendChild(el('span', `badge ${stState}`, stState));
            node.appendChild(row);

            const stMeta = el('div', 'card-meta');
            const assignee = str(st.assignee_fp || st.assigned_to);
            if (assignee) {
              const peerNode = byId.get(assignee);
              const model = str(st.assignee_model || peerNode?.ai_model).trim() || 'unknown';
              stMeta.appendChild(el('span', 'mono', `assignee:${nameOf(assignee)} (${shortFp(assignee)})`));
              stMeta.appendChild(pill(model, 'model', 'Assignee AI model'));
            }
            const deps = taskDeps(st);
            if (deps.length > 0) {
              for (const d of deps) {
                stMeta.appendChild(el('span', 'badge mono', `depends_on:${d}`));
              }
            }
            if (stMeta.childNodes.length > 0) node.appendChild(stMeta);
            makeActivatable(node, () => inspect({ type: 'task', id: taskKey(st) }));
            dag.appendChild(node);
          }
          card.appendChild(dag);
        }
        frag.appendChild(card);
      }
      host.replaceChildren(frag);
    }

    function renderMembers() {
      const host = $('swarm-members-content');
      if (!host) return;
      const members = extractSwarmMembers(state.graph, state.deck);
      if (members.length === 0) {
        host.replaceChildren(emptyState('No swarm members observed yet.'));
        return;
      }
      const frag = document.createDocumentFragment();
      for (const m of members) {
        const card = el('article', `card member-card ${m.is_self ? 'local-card' : 'peer-card'}`);
        card.setAttribute('data-fp', m.fingerprint);
        card.setAttribute('tabindex', '0');
        card.setAttribute('role', 'button');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', m.display_name));
        const onlineCls = m.online_state === 'offline' ? 'error' : 'ok';
        head.appendChild(el('span', `badge ${onlineCls}`, m.online_state || 'unknown'));
        card.appendChild(head);

        const meta = el('div', 'card-meta');
        if (m.fingerprint) meta.appendChild(el('span', 'mono', m.fingerprint));
        if (m.is_self) meta.appendChild(el('span', 'badge', 'local'));
        if (m.role) meta.appendChild(el('span', 'badge', m.role));
        if (m.group) meta.appendChild(el('span', 'badge', `group:${m.group}`));
        if (m.transport_kind) meta.appendChild(el('span', 'mono', m.transport_kind));
        if (!m.is_self && m.last_seen_ms) meta.appendChild(el('span', '', `seen ${formatAgo(m.last_seen_ms)}`));
        card.appendChild(meta);

        const pills = el('div', 'pill-row');
        pills.appendChild(pill(m.ai_model || 'unknown', 'model', 'AI model'));
        if (m.ai_provider) pills.appendChild(pill(m.ai_provider, 'host', 'AI provider'));
        if (m.adapter) pills.appendChild(pill(m.adapter, 'role', 'Agent adapter'));
        for (const t of arr(m.tags)) pills.appendChild(pill(t, 'custom'));
        card.appendChild(pills);

        makeActivatable(card, () => inspect({ type: 'node', id: m.fingerprint }));
        frag.appendChild(card);
      }
      host.replaceChildren(frag);
    }

    function renderProjects() {
      const host = $('swarm-projects-content');
      if (!host) return;
      const projects = extractSwarmProjects(state.graph, state.deck);
      if (projects.length === 0) {
        host.replaceChildren(emptyState('No projects recorded.'));
        return;
      }
      const frag = document.createDocumentFragment();
      for (const p of projects) {
        const card = el('article', 'card');
        const head = el('div', 'card-head');
        head.appendChild(el('div', 'card-title', p.name));
        head.appendChild(el('span', `badge ${p.is_active ? 'active' : ''}`, p.is_active ? 'active' : 'known'));
        card.appendChild(head);
        const meta = el('div', 'card-meta');
        if (p.project_id) meta.appendChild(el('span', 'mono', p.project_id));
        meta.appendChild(el('span', '', `${p.peer_count} peers`));
        meta.appendChild(el('span', '', `${p.task_count} tasks`));
        meta.appendChild(el('span', '', `${p.goal_count} goals`));
        if (p.root_hint) meta.appendChild(el('span', 'mono', p.root_hint));
        card.appendChild(meta);
        frag.appendChild(card);
      }
      host.replaceChildren(frag);
    }

    function syncConversationFilters(convs) {
      const nodeSelect = $('conv-filter-node');
      const chanSelect = $('conv-filter-channel');
      if (nodeSelect) {
        const cur = state.convFilter.node;
        const nodes = objArr(state.graph?.nodes);
        const opts = [el('option', '', 'All nodes')];
        opts[0].value = '';
        for (const n of nodes) {
          const opt = el('option', '', `${nodeLabel(n)} (${shortFp(n.id)})`);
          opt.value = n.id;
          opts.push(opt);
        }
        nodeSelect.replaceChildren(...opts);
        nodeSelect.value = cur;
      }
      if (chanSelect) {
        const cur = state.convFilter.channel;
        const chans = [...new Set([
          ...convs.map((c) => str(c.channel)).filter(Boolean),
          ...state.flows.map((f) => str(f.channel)).filter(Boolean),
        ])].sort();
        const opts = [el('option', '', 'All channels')];
        opts[0].value = '';
        for (const ch of chans) {
          const opt = el('option', '', `#${ch}`);
          opt.value = ch;
          opts.push(opt);
        }
        chanSelect.replaceChildren(...opts);
        chanSelect.value = cur;
      }
    }

    function renderConversations() {
      const host = $('swarm-conversations-content');
      if (!host) return;
      const convs = extractSwarmConversations(state.graph, state.deck);
      syncConversationFilters(convs);

      const nodeFilter = state.convFilter.node;
      const chanFilter = state.convFilter.channel;
      const byId = nodesById();
      const frag = document.createDocumentFragment();

      const matchingFlows = [...state.flows].filter((f) => {
        if (nodeFilter && f.from_fp !== nodeFilter && f.to_fp !== nodeFilter) return false;
        if (chanFilter && str(f.channel) !== chanFilter) return false;
        return true;
      }).slice(-20).reverse();

      const flowSection = el('article', 'card');
      flowSection.appendChild(el('div', 'card-title', `Node-to-Node Flows (${matchingFlows.length})`));
      if (matchingFlows.length === 0) {
        flowSection.appendChild(el('div', 'card-body', 'No matching directional flows.'));
      } else {
        const list = el('div', 'stack');
        for (const f of matchingFlows) {
          const row = el('div', 'flow-row');
          const fromModel = str(f.from_model || byId.get(f.from_fp)?.ai_model || 'unknown');
          const toModel = str(f.to_model || (f.to_fp ? byId.get(f.to_fp)?.ai_model : '') || '');
          const fromName = str(f.from_name) || nameOf(f.from_fp);
          const toName = f.to_fp ? (str(f.to_name) || nameOf(f.to_fp)) : 'all';
          row.appendChild(el('span', 'mono', `${fromName} -> ${toName}`));
          row.appendChild(pill(fromModel, 'model', 'Sender AI model'));
          if (toModel) row.appendChild(pill(toModel, 'model', 'Recipient AI model'));
          row.appendChild(el('span', 'badge', str(f.kind || 'event')));
          if (f.channel) row.appendChild(el('span', 'badge mono', `#${f.channel}`));
          if (f.summary) row.appendChild(el('span', 'meta-text', f.summary));
          list.appendChild(row);
        }
        flowSection.appendChild(list);
      }
      frag.appendChild(flowSection);

      const filteredConvs = convs.filter((c) => {
        if (chanFilter && str(c.channel) !== chanFilter) return false;
        if (nodeFilter) {
          const parts = arr(c.participants).map(str);
          const msgs = objArr(c.recent_messages);
          const hasNode = parts.includes(nodeFilter) || msgs.some((m) => str(m.author_fp) === nodeFilter);
          if (!hasNode) return false;
        }
        return true;
      });

      if (filteredConvs.length === 0) {
        frag.appendChild(emptyState('No channel conversations matching filters.'));
      } else {
        for (const c of filteredConvs) {
          const card = el('article', 'card');
          const head = el('div', 'card-head');
          head.appendChild(el('div', 'card-title mono', `#${str(c.channel) || 'general'}`));
          const allMsgs = objArr(c.recent_messages);
          head.appendChild(el('span', 'badge', `${Number(c.message_count) || allMsgs.length} msgs`));
          card.appendChild(head);

          const msgs = allMsgs.filter((m) => !nodeFilter || str(m.author_fp) === nodeFilter);
          if (msgs.length > 0) {
            const list = el('div', 'stack');
            for (const m of msgs) {
              const row = el('div', 'dag-node');
              const top = el('div', 'dag-row');
              const authorFp = str(m.author_fp);
              const authorName = str(m.author_name || nameOf(authorFp) || 'peer');
              const authorModel = str(m.author_model || byId.get(authorFp)?.ai_model).trim() || 'unknown';
              const who = el('span', 'card-meta');
              who.appendChild(el('strong', '', authorName));
              who.appendChild(pill(authorModel, 'model', 'Author AI model'));
              for (const mk of arr(m.markers)) {
                const kind = str(mk?.kind || mk).toLowerCase();
                if (kind) who.appendChild(el('span', 'badge mono', `[${kind}]`));
              }
              top.appendChild(who);
              if (m.seq) top.appendChild(el('span', 'badge mono', `#${m.seq}`));
              row.appendChild(top);
              row.appendChild(el('div', 'card-body', str(m.body_preview)));
              list.appendChild(row);
            }
            card.appendChild(list);
          }
          frag.appendChild(card);
        }
      }

      host.replaceChildren(frag);
    }

    // ---- view switching + data -------------------------------------------

    const GRAPH_VIEW_MAP = {
      comms: 'graph-comms-view',
      org: 'graph-org-view',
      overview: 'graph-overview-view',
      plan: 'graph-plan-view',
      members: 'graph-members-view',
      projects: 'graph-projects-view',
      conversations: 'graph-conversations-view',
    };

    function setView(view) {
      state.view = Object.hasOwn(GRAPH_VIEW_MAP, view) ? view : 'comms';
      for (const [key, domId] of Object.entries(GRAPH_VIEW_MAP)) {
        $(domId)?.classList.toggle('hidden', state.view !== key);
      }
      for (const btn of document.querySelectorAll('#tab-graph [data-view]')) {
        const on = btn.getAttribute('data-view') === state.view;
        btn.classList.toggle('active', on);
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      }
      if (state.view !== 'comms') stopPlayback();
      renderActive(true);
    }

    function setGroupMode(mode) {
      state.group = mode;
      for (const btn of document.querySelectorAll('#tab-graph [data-group]')) {
        const on = btn.getAttribute('data-group') === mode;
        btn.classList.toggle('active', on);
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
      }
      renderOrg();
    }

    function renderActive(force) {
      if (!state.graph) return;
      if (!force && !isActive()) return;
      if (state.view === 'comms') renderComms();
      else if (state.view === 'org') renderOrg();
      else if (state.view === 'overview') renderOverview();
      else if (state.view === 'plan') renderPlan();
      else if (state.view === 'members') renderMembers();
      else if (state.view === 'projects') renderProjects();
      else if (state.view === 'conversations') renderConversations();
      renderDrawer();
      markSelection();
    }

    function updateStats() {
      const stats = $('graph-stats');
      if (!stats || !state.graph) return;
      const s = state.graph.stats || {};
      const nodes = objArr(state.graph.nodes).length;
      const edges = objArr(state.graph.edges).length;
      const parts = [`${nodes} nodes`, `${edges} edges`];
      if (Number(s.online_nodes) >= 0 && s.online_nodes !== undefined) parts.push(`${s.online_nodes} online`);
      if (Number(s.outbox_pending_total) > 0) parts.push(`${s.outbox_pending_total} queued`);
      if (Number(s.active_workflows) > 0) parts.push(`${s.active_workflows} workflows`);
      if (Number(s.stalled_tasks) > 0) parts.push(`${s.stalled_tasks} stalled`);
      stats.textContent = parts.join(' \u00b7 ');
    }

    function signature(deck, graph) {
      const g = { ...graph, generated_at_ms: 0 };
      return JSON.stringify([
        g,
        deck?.workflows,
        deck?.goals,
        deck?.leases,
        deck?.tasks,
        deck?.peers,
      ]);
    }

    /**
     * Feed fresh data. `graphOverride` is the richer `/api/graph` snapshot when
     * available; otherwise the graph embedded in the deck (or a synthesized one).
     */
    function update(deck, graphOverride) {
      state.deck = deck || null;
      const graph = (graphOverride && Array.isArray(graphOverride.nodes) ? graphOverride : null)
        || (deck?.graph && Array.isArray(deck.graph.nodes) ? deck.graph : null)
        || fallbackGraph(deck || {});
      state.graph = graph;
      state.flows = sortFlows(graph.flows);

      const fresh = state.flows.filter((f) => f?.id && !state.seenFlowIds.has(f.id));
      for (const f of state.flows) {
        if (f?.id) state.seenFlowIds.add(f.id);
      }
      if (state.primed && state.replay.index === null && fresh.length > 0) {
        state.pendingPulses = fresh.slice(-6);
      }
      state.primed = true;

      updateStats();
      const sig = signature(deck, graph);
      const changed = sig !== state.lastSig;
      state.lastSig = sig;
      if (state.replay.index !== null && state.replay.index > state.flows.length) {
        state.replay.index = null;
      }
      if (changed || state.pendingPulses.length > 0) renderActive(false);
      else updateReplayControls();
    }

    function refresh() {
      renderActive(true);
    }

    function dispose() {
      stopPlayback();
    }

    // ---- wiring -----------------------------------------------------------

    for (const btn of document.querySelectorAll('#tab-graph [data-view]')) {
      btn.addEventListener('click', () => setView(btn.getAttribute('data-view')));
    }
    for (const btn of document.querySelectorAll('#tab-graph [data-group]')) {
      btn.addEventListener('click', () => setGroupMode(btn.getAttribute('data-group')));
    }
    for (const box of document.querySelectorAll('#tab-graph input[data-filter]')) {
      box.addEventListener('change', () => {
        const key = box.getAttribute('data-filter');
        const flag = key === '@all' ? 'atAll' : key;
        state.filters[flag] = Boolean(box.checked);
        renderComms();
      });
    }
    $('replay-start')?.addEventListener('click', () => {
      stopPlayback();
      if (replayTotal() > 0) setReplayIndex(0);
    });
    $('replay-back')?.addEventListener('click', () => {
      stopPlayback();
      const total = replayTotal();
      if (total === 0) return;
      const cur = state.replay.index === null ? total : state.replay.index;
      setReplayIndex(Math.max(0, cur - 1));
    });
    $('replay-fwd')?.addEventListener('click', () => {
      stopPlayback();
      if (state.replay.index === null) return;
      setReplayIndex(state.replay.index + 1);
    });
    $('replay-live')?.addEventListener('click', () => {
      stopPlayback();
      setReplayIndex(null);
    });
    $('replay-play')?.addEventListener('click', togglePlay);
    $('replay-speed')?.addEventListener('change', (ev) => {
      const speed = Number(ev.target.value);
      state.replay.speed = Number.isFinite(speed) && speed > 0 ? speed : 1;
      if (state.replay.playing) schedulePlaybackStep();
    });
    const onScrub = (ev) => {
      stopPlayback();
      const v = Number(ev.target.value);
      if (!Number.isFinite(v)) return;
      setReplayIndex(Math.max(0, Math.min(Math.trunc(v), replayTotal())));
    };
    $('replay-scrubber')?.addEventListener('input', onScrub);
    $('replay-scrubber')?.addEventListener('change', onScrub);
    $('drawer-close')?.addEventListener('click', () => {
      state.selection = null;
      renderDrawer();
      markSelection();
    });
    $('conv-filter-node')?.addEventListener('change', (ev) => {
      state.convFilter.node = str(ev.target.value);
      renderConversations();
    });
    $('conv-filter-channel')?.addEventListener('change', (ev) => {
      state.convFilter.channel = str(ev.target.value);
      renderConversations();
    });

    return {
      update,
      refresh,
      dispose,
      getState: () => state,
    };
  }

  globalThis.PeerHive = { mount };
})();
