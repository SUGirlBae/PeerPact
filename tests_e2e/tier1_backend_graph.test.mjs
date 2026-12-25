// Tier 1 (Core): Area 1 (Member Tags & Cross-Node Sync) + Area 2 (Swarm Node Graph & /v1/deck).
// Strictly opaque-box tests against live peerpact-node binaries over loopback HTTP/MCP and real P2P wire transport.

import test from 'node:test';
import assert from 'node:assert/strict';

import { STRUCTURED_TASK_EVIDENCE } from './lib/scenario.mjs';
import {
  pairTwoNodes,
  startNode,
  startRelay,
  waitFor,
} from './lib/harness.mjs';

async function startNodes(specs) {
  const settled = await Promise.allSettled(specs.map((spec) => startNode(spec)));
  const rejected = settled.find((r) => r.status === 'rejected');
  if (rejected) {
    await Promise.allSettled(
      settled.filter((r) => r.status === 'fulfilled').map((r) => r.value.stop()),
    );
    throw rejected.reason;
  }
  return settled.map((r) => r.value);
}

// ============================================================================
// Area 1: Member Tags & Cross-Node Sync (F1, F2, F3) — >= 5 Core Tests
// ============================================================================

test('tier1_area1_self_member_tags_set_add_remove_normalize_and_dedupe', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'Alpha' });
    // 1. Set tags with mixed case and duplicates -> normalized lowercase sorted unique.
    const setRes = await node.httpJson('POST', '/v1/members/tags', {
      body: {
        project_id: 'proj-tags',
        tags: ['Role:Lead', 'rust', 'api:v1', 'rust', 'backend_core'],
      },
    });
    assert.equal(setRes.status, 200, `POST /v1/members/tags failed: ${setRes.text}`);
    assert.equal(setRes.json?.ok, true, `Expected ok=true: ${setRes.text}`);
    const d1 = setRes.json.data;
    assert.equal(d1.project_id, 'proj-tags');
    assert.equal(d1.fingerprint, node.deviceFp);
    assert.equal(d1.is_self, true);
    assert.deepEqual(d1.self_tags, ['api:v1', 'backend_core', 'role:lead', 'rust']);
    assert.deepEqual(d1.tags, ['api:v1', 'backend_core', 'role:lead', 'rust']);
    assert.equal(typeof d1.synced_peers, 'number');

    // 2. Add & remove delta update.
    const deltaRes = await node.httpJson('POST', '/v1/members/tags', {
      body: {
        project_id: 'proj-tags',
        add: ['Graph:Obs', 'rust'],
        remove: ['api:v1'],
      },
    });
    assert.equal(deltaRes.status, 200, deltaRes.text);
    assert.equal(deltaRes.json?.ok, true, deltaRes.text);
    const d2 = deltaRes.json.data;
    assert.deepEqual(d2.self_tags, ['backend_core', 'graph:obs', 'role:lead', 'rust']);
    assert.deepEqual(d2.tags, ['backend_core', 'graph:obs', 'role:lead', 'rust']);
  } finally {
    if (node) await node.stop();
  }
});

test('tier1_area1_peer_local_tags_preserve_separation_from_peer_self_tags', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([{ name: 'Alpha' }, { name: 'Beta' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-sep' });

    // B sets its authoritative self_tags.
    const bSet = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-sep', tags: ['worker', 'rust'] },
    });
    assert.equal(bSet.status, 200, bSet.text);
    assert.equal(bSet.json?.ok, true, bSet.text);

    // Wait until A observes B's self_tags.
    await waitFor(async () => {
      const list = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-sep' }, { requireOk: true });
      const peerB = list.data.peers.find((p) => p.fingerprint === nodeB.deviceFp);
      return peerB && Array.isArray(peerB.self_tags) && peerB.self_tags.includes('rust') ? peerB : null;
    }, { message: 'Node A did not observe Node B self_tags' });

    // A sets coordinator local_tags on B.
    const aAnnotate = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: {
        project_id: 'proj-sep',
        fingerprint: nodeB.deviceFp,
        add: ['priority:high', 'team:backend'],
      },
    });
    assert.equal(aAnnotate.status, 200, aAnnotate.text);
    assert.equal(aAnnotate.json?.ok, true, aAnnotate.text);
    const resData = aAnnotate.json.data;
    assert.equal(resData.is_self, false);
    assert.equal(resData.fingerprint, nodeB.deviceFp);
    assert.deepEqual(resData.self_tags, ['rust', 'worker']);
    assert.deepEqual(resData.local_tags, ['priority:high', 'team:backend']);
    assert.deepEqual(resData.tags, ['priority:high', 'rust', 'team:backend', 'worker']);

    // Remove one local tag without touching self_tags.
    const aRemove = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: {
        project_id: 'proj-sep',
        fingerprint: nodeB.deviceFp,
        remove: ['team:backend', 'rust'],
      },
    });
    assert.equal(aRemove.status, 200, aRemove.text);
    assert.deepEqual(aRemove.json.data.self_tags, ['rust', 'worker']);
    assert.deepEqual(aRemove.json.data.local_tags, ['priority:high']);
    assert.deepEqual(aRemove.json.data.tags, ['priority:high', 'rust', 'worker']);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area1_cross_node_member_tags_sync_and_emit_pending_event', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([{ name: 'Alpha' }, { name: 'Beta' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-sync' });

    const bUpdate = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: {
        project_id: 'proj-sync',
        tags: ['gpu:cuda', 'role:builder'],
        sync: true,
      },
    });
    assert.equal(bUpdate.status, 200, bUpdate.text);
    assert.equal(bUpdate.json?.ok, true, bUpdate.text);
    assert.ok(bUpdate.json.data.synced_peers >= 1, `Expected synced_peers >= 1, got ${bUpdate.text}`);

    // Node A observes B's updated self_tags in peerpact_peer_list.
    const peerBInList = await waitFor(async () => {
      const list = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-sync' }, { requireOk: true });
      const p = list.data.peers.find((x) => x.fingerprint === nodeB.deviceFp);
      return p && Array.isArray(p.self_tags) && p.self_tags.includes('gpu:cuda') ? p : null;
    }, { message: 'A peerpact_peer_list missing synced self_tags from B' });
    assert.deepEqual(peerBInList.self_tags, ['gpu:cuda', 'role:builder']);
    assert.deepEqual(peerBInList.tags, ['gpu:cuda', 'role:builder']);

    // Node A also observes B's tags in GET /v1/deck.
    const deckA = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-sync');
    assert.equal(deckA.status, 200, deckA.text);
    const deckPeerB = deckA.json.data.peers.find((x) => x.fingerprint === nodeB.deviceFp);
    assert.ok(deckPeerB, 'B present in /v1/deck peers');
    assert.deepEqual(deckPeerB.self_tags, ['gpu:cuda', 'role:builder']);

    // Node A receives a member tag event in /v1/events/pending.
    const pendingRes = await waitFor(async () => {
      const p = await nodeA.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-sync');
      const events = p.json?.events || [];
      return events.find((ev) => ev.author_fp === nodeB.deviceFp && (
        String(ev.kind).includes('tag')
        || String(ev.body).includes('gpu:cuda')
        || (Array.isArray(ev.tags) && ev.tags.includes('gpu:cuda'))
      )) || null;
    }, { message: 'Node A never received member tag update event in /v1/events/pending' });
    assert.equal(pendingRes.author_fp, nodeB.deviceFp);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area1_peer_list_filtering_mutation_and_status_local_tags', async () => {
  let nodeA = null;
  let nodeB = null;
  let nodeC = null;
  try {
    [nodeA, nodeB, nodeC] = await startNodes([{ name: 'Alpha' }, { name: 'Beta' }, { name: 'Gamma' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'default' });
    await pairTwoNodes(nodeA, nodeC, { projectId: 'default' });

    // Mutate self tags via peerpact_peer_list and inspect peerpact_status.
    const selfMut = await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'default',
      set_tags: ['coordinator', 'host:linux'],
      include_self: true,
    }, { requireOk: true });
    assert.ok(selfMut.data.self_node, 'peerpact_peer_list with include_self must include self_node');
    assert.deepEqual(selfMut.data.self_node.tags, ['coordinator', 'host:linux']);

    const statusRes = await nodeA.toolCall('peerpact_status', { project_id: 'default' }, { requireOk: true });
    assert.deepEqual(statusRes.data.local_tags, ['coordinator', 'host:linux']);

    // Mutate target peer local tags via peerpact_peer_list add_tags/remove_tags.
    await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'default',
      target_fp: nodeB.deviceFp,
      add_tags: ['rust', 'db'],
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'default',
      target_fp: nodeC.deviceFp,
      set_tags: ['frontend', 'ui'],
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'default',
      target_fp: nodeB.deviceFp,
      remove_tags: ['db'],
    }, { requireOk: true });

    // Filter by tag = 'rust' -> returns only B (not C).
    const filtered = await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'default',
      tag: 'rust',
    }, { requireOk: true });
    assert.deepEqual(
      filtered.data.peers.map((p) => p.fingerprint),
      [nodeB.deviceFp],
    );
    const peerB = filtered.data.peers[0];
    assert.deepEqual(peerB.tags, ['rust']);
    assert.ok('paired_at' in peerB);
    assert.ok('last_seen_at' in peerB);
    assert.ok('endpoint' in peerB);
    assert.ok('channels' in peerB);
    assert.ok('outbox_pending' in peerB);
    assert.ok('active_tasks_count' in peerB);
    assert.ok('active_leases_count' in peerB);
    assert.ok('transport_path' in peerB);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
    if (nodeC) await nodeC.stop();
  }
});

test('tier1_area1_tag_mention_resolution_targets_only_matching_peers', async () => {
  let nodeA = null;
  let nodeB = null;
  let nodeC = null;
  try {
    [nodeA, nodeB, nodeC] = await startNodes([
      { name: 'Lead' },
      { name: 'RustWorker' },
      { name: 'FrontendWorker' },
    ]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-mention' });
    await pairTwoNodes(nodeA, nodeC, { projectId: 'proj-mention' });

    const bTagRes = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-mention', tags: ['rust-backend'] },
    });
    assert.equal(bTagRes.status, 200, bTagRes.text);
    assert.equal(bTagRes.json?.ok, true, bTagRes.text);
    const cTagRes = await nodeC.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-mention', tags: ['web-ui'] },
    });
    assert.equal(cTagRes.status, 200, cTagRes.text);
    assert.equal(cTagRes.json?.ok, true, cTagRes.text);

    // Wait until A knows both peers' tags.
    await waitFor(async () => {
      const list = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-mention' }, { requireOk: true });
      const bOk = list.data.peers.some((p) => p.fingerprint === nodeB.deviceFp && (p.tags || []).includes('rust-backend'));
      const cOk = list.data.peers.some((p) => p.fingerprint === nodeC.deviceFp && (p.tags || []).includes('web-ui'));
      return bOk && cOk;
    }, { message: 'Node A did not learn tags of both B and C' });

    const markerText = 'Please audit storage crate @tag:rust-backend';
    const post = await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-mention',
      channel: 'ops',
      text: markerText,
    }, { requireOk: true });

    const mentions = post.data.mentions || [];
    assert.ok(
      mentions.includes(`@${nodeB.deviceFp}`),
      `Expected mentions to include @${nodeB.deviceFp}, got ${JSON.stringify(mentions)}`,
    );
    assert.equal(
      mentions.includes(`@${nodeC.deviceFp}`),
      false,
      `Expected mentions NOT to include @${nodeC.deviceFp}, got ${JSON.stringify(mentions)}`,
    );

    // Wait for B's mentions_only inbox to receive the targeted post.
    const bWakeEv = await waitFor(async () => {
      const pending = await nodeB.httpJson(
        'GET',
        '/v1/events/pending?since=0&project_id=proj-mention&mentions_only=true',
      );
      return (pending.json?.events || []).find((e) => String(e.body).includes(markerText)) || null;
    }, { message: 'Node B mentions_only inbox did not wake on @tag:rust-backend' });
    assert.ok((bWakeEv.mentions || []).includes(`@${nodeB.deviceFp}`));

    // Ensure message arrived on C's board, yet C's mentions_only=true pending does NOT wake on it.
    await waitFor(async () => {
      const board = await nodeC.toolCall('peerpact_board_read', {
        project_id: 'proj-mention',
        channel: 'ops',
      }, { requireOk: true });
      return (board.data.messages || []).some((m) => String(m.body).includes(markerText));
    }, { message: 'Node C never received board message' });

    const cMentionsPending = await nodeC.httpJson(
      'GET',
      '/v1/events/pending?since=0&project_id=proj-mention&mentions_only=true',
    );
    const cMatchingWake = (cMentionsPending.json?.events || []).filter(
      (e) => String(e.body).includes(markerText),
    );
    assert.equal(
      cMatchingWake.length,
      0,
      `Node C must not wake under mentions_only for @tag:rust-backend, got ${JSON.stringify(cMatchingWake)}`,
    );
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
    if (nodeC) await nodeC.stop();
  }
});

// ============================================================================
// Area 2: Swarm-like Node Graph & /v1/deck + /v1/graph (F4) — >= 5 Core Tests
// ============================================================================

test('tier1_area2_deck_preserves_baseline_and_adds_enriched_swarm_fields', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([{ name: 'DeckHost' }, { name: 'DeckPeer' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-deck' });
    const tagRes = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-deck', tags: ['coord'] },
    });
    assert.equal(tagRes.status, 200, tagRes.text);
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-deck',
      channel: 'design',
      text: 'Deck baseline check',
    }, { requireOk: true });

    const deckRes = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-deck');
    assert.equal(deckRes.status, 200, deckRes.text);
    assert.equal(deckRes.json?.ok, true, deckRes.text);
    const deck = deckRes.json.data;

    // 1. All baseline keys preserved.
    for (const key of [
      'project_id',
      'device_fp',
      'killed',
      'transport_state',
      'peers',
      'goals',
      'workflows',
      'tasks',
      'leases',
      'board_messages',
      'pending_events',
      'dropped_events',
      'audit_tail',
    ]) {
      assert.ok(key in deck, `GET /v1/deck missing baseline key '${key}'`);
    }

    // 2. Additive M1 fields present.
    assert.ok(deck.local_node && typeof deck.local_node === 'object', 'missing local_node');
    assert.equal(deck.local_node.fingerprint, nodeA.deviceFp);
    assert.equal(deck.local_node.display_name, 'DeckHost');
    assert.ok(Array.isArray(deck.local_node.tags));
    assert.ok(deck.local_node.tags.includes('coord'));
    assert.ok(Array.isArray(deck.channels), 'missing channels array');
    assert.ok(deck.channels.includes('design'));
    assert.ok(Array.isArray(deck.boost_sessions), 'missing boost_sessions array');
    assert.ok(Array.isArray(deck.telemetry_events), 'missing telemetry_events array');
    assert.ok(deck.graph && typeof deck.graph === 'object', 'missing embedded graph snapshot');

    // 3. Enriched peers[] fields.
    const peerB = deck.peers.find((p) => p.fingerprint === nodeB.deviceFp);
    assert.ok(peerB, 'paired peer B present in deck.peers');
    for (const field of [
      'tags',
      'self_tags',
      'local_tags',
      'paired_at',
      'last_seen_at',
      'endpoint',
      'channels',
      'outbox_pending',
      'active_tasks_count',
      'active_leases_count',
      'transport_path',
      'stalled',
    ]) {
      assert.ok(field in peerB, `deck.peers[0] missing enriched field '${field}'`);
    }

    assert.ok(Array.isArray(deck.board_messages) && deck.board_messages.length >= 1, 'deck.board_messages non-empty');
    const bm0 = deck.board_messages[0];
    for (const field of ['author_name', 'mentions', 'tags', 'markers', 'thread_id', 'to_fp']) {
      assert.ok(field in bm0, `deck.board_messages[0] missing metadata field '${field}'`);
    }
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area2_graph_endpoint_returns_complete_graph_snapshot_schema', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([{ name: 'GraphSelf' }, { name: 'GraphPeer' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-graph' });
    const aTag = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-graph', tags: ['lead'] },
    });
    assert.equal(aTag.status, 200, aTag.text);
    const bTag = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-graph', tags: ['worker'] },
    });
    assert.equal(bTag.status, 200, bTag.text);
    await nodeA.toolCall('peerpact_workflow_run', {
      mode: 'teamwork',
      project_id: 'proj-graph',
      goal: 'Graph schema test goal',
      peers: [nodeB.deviceFp],
      owned_paths: ['src/mod.rs'],
    }, { requireOk: true });

    const graphRes = await waitFor(async () => {
      const r = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-graph');
      if (r.status !== 200 || !r.json?.ok) return null;
      const g = r.json.data;
      const bNode = (g.nodes || []).find((n) => n.id === nodeB.deviceFp);
      return bNode && (bNode.tags || []).includes('worker') ? g : null;
    }, { message: 'GET /v1/graph did not reflect paired peer tags' });

    assert.equal(graphRes.project_id, 'proj-graph');
    assert.equal(typeof graphRes.generated_at_ms, 'number');
    assert.equal(graphRes.self_fp, nodeA.deviceFp);

    assert.ok(Array.isArray(graphRes.nodes) && graphRes.nodes.length >= 2);
    const selfNode = graphRes.nodes.find((n) => n.is_self === true);
    assert.ok(selfNode, 'self node present');
    assert.equal(selfNode.id, nodeA.deviceFp);
    assert.ok(selfNode.tags.includes('lead'));

    assert.ok(graphRes.groups && typeof graphRes.groups === 'object');
    assert.ok(Array.isArray(graphRes.groups.channels));
    assert.ok(Array.isArray(graphRes.groups.tags));
    assert.ok(Array.isArray(graphRes.groups.roles));
    assert.ok(Array.isArray(graphRes.groups.goals));
    assert.ok(graphRes.groups.tags.some((t) => t.tag === 'worker' && t.members.includes(nodeB.deviceFp)));

    assert.ok(Array.isArray(graphRes.edges));
    assert.ok(Array.isArray(graphRes.flows));
    assert.ok(graphRes.stats && typeof graphRes.stats === 'object');
    assert.equal(typeof graphRes.stats.total_nodes, 'number');
    assert.equal(typeof graphRes.stats.online_nodes, 'number');
    assert.equal(typeof graphRes.stats.total_edges, 'number');
    assert.equal(typeof graphRes.stats.outbox_pending_total, 'number');
    assert.equal(typeof graphRes.stats.active_workflows, 'number');
    assert.equal(typeof graphRes.stats.stalled_tasks, 'number');
    assert.ok(graphRes.stats.total_nodes >= 2);
    assert.ok(graphRes.stats.online_nodes >= 2);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area2_graph_captures_transport_board_task_boost_and_lease_edges', async () => {
  let relay = null;
  let nodeA = null;
  let nodeB = null;
  try {
    relay = await startRelay({ token: 'e2e-relay-tok' });
    [nodeA, nodeB] = await startNodes([
      { name: 'EdgeA', relayUrl: relay.url, relayToken: relay.token },
      { name: 'EdgeB', relayUrl: relay.url, relayToken: relay.token },
    ]);
    // Pair directly (direct_tcp path).
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-edges', mode: 'direct' });

    // 1. Board edges: broadcast, @mention, unicast, reply.
    const rootPost = await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-edges',
      channel: 'eng',
      text: '@all Broadcast message',
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-edges',
      channel: 'eng',
      text: `Mentioning @${nodeB.deviceFp}`,
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-edges',
      channel: 'eng',
      text: 'Direct unicast message',
      to: nodeB.deviceFp,
    }, { requireOk: true });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-edges',
      channel: 'eng',
      text: 'Threaded reply',
      ref_seq: rootPost.data.seq,
    }, { requireOk: true });

    // 2. Task DAG edges: task_assign, task_dep, task_verify.
    const t1 = await nodeA.toolCall('peerpact_task_propose', {
      project_id: 'proj-edges',
      title: 'Step 1',
      assigned_to: nodeB.deviceFp,
      owned_paths: ['step1.txt'],
    }, { requireOk: true });
    const t2 = await nodeA.toolCall('peerpact_task_propose', {
      project_id: 'proj-edges',
      title: 'Step 2',
      assigned_to: nodeB.deviceFp,
      owned_paths: ['step2.txt'],
      depends_on: [t1.data.task_id],
    }, { requireOk: true });

    await waitFor(async () => {
      const d = await nodeB.httpJson('GET', '/v1/deck?project_id=proj-edges');
      return (d.json?.data?.tasks || []).some((t) => t.task_id === t1.data.task_id);
    }, { message: 'Node B did not receive t1' });

    await nodeB.toolCall('peerpact_task_accept', { project_id: 'proj-edges', task_id: t1.data.task_id }, { requireOk: true });
    await nodeB.toolCall('peerpact_task_update', { project_id: 'proj-edges', task_id: t1.data.task_id, state: 'active' }, { requireOk: true });
    await nodeB.toolCall('peerpact_task_submit', { project_id: 'proj-edges', task_id: t1.data.task_id, evidence: STRUCTURED_TASK_EVIDENCE }, { requireOk: true });

    await waitFor(async () => {
      const d = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-edges');
      return (d.json?.data?.tasks || []).some((t) => t.task_id === t1.data.task_id && t.state === 'submitted');
    }, { message: 'Node A did not observe t1 submitted' });

    await nodeA.toolCall('peerpact_task_verify', { project_id: 'proj-edges', task_id: t1.data.task_id }, { requireOk: true });
    assert.ok(t2.data.task_id);

    // 3. Boost edge.
    const boost = await nodeA.toolCall('peerpact_boost_request', {
      project_id: 'proj-edges',
      question: 'Need architectural escalation',
      responder_fp: nodeB.deviceFp,
      max_rounds: 3,
      turn_budget: 6,
    }, { requireOk: true });
    await waitFor(async () => {
      const d = await nodeB.httpJson('GET', '/v1/deck?project_id=proj-edges');
      return (d.json?.data?.boost_sessions || []).some((b) => b.boost_id === boost.data.boost_id);
    }, { message: 'Node B did not receive boost_session' });
    await nodeB.toolCall('peerpact_boost_round', {
      boost_id: boost.data.boost_id,
      text: 'Round 1 analysis',
    }, { requireOk: true });

    // 4. Lease edge.
    await nodeA.toolCall('peerpact_lease_acquire', {
      project_id: 'proj-edges',
      rel_path: 'leased.txt',
      ttl_s: 300,
    }, { requireOk: true });

    const graphRes = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-edges');
    assert.equal(graphRes.status, 200, graphRes.text);
    const edges = graphRes.json.data.edges || [];
    const edgeKinds = new Set(edges.map((e) => e.kind));

    for (const expectedKind of [
      'transport',
      'broadcast',
      'mention',
      'unicast',
      'reply',
      'task_assign',
      'task_dep',
      'task_verify',
      'boost',
      'lease',
    ]) {
      assert.ok(
        edgeKinds.has(expectedKind),
        `Expected graph.edges to include kind '${expectedKind}', saw: ${JSON.stringify([...edgeKinds])}`,
      );
    }
    const transportEdge = edges.find((e) => e.kind === 'transport');
    assert.equal(transportEdge.transport_path, 'direct_tcp');
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
    if (relay) await relay.stop();
  }
});

test('tier1_area2_board_messages_and_pending_events_resolve_author_name_across_nodes', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([
      { name: 'AliceCoordinator' },
      { name: 'BobSpecialist' },
    ]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-names' });

    const msgText = `Author name resolution test @${nodeA.deviceFp}`;
    await nodeB.toolCall('peerpact_board_post', {
      project_id: 'proj-names',
      channel: 'general',
      text: msgText,
      tags: ['audit', 'sync'],
      markers: [{ kind: 'done' }],
      thread_id: 'thr-names-1',
      to: nodeA.deviceFp,
    }, { requireOk: true });

    const pendingEv = await waitFor(async () => {
      const p = await nodeA.httpJson('GET', '/v1/events/pending?since=0&project_id=proj-names');
      return (p.json?.events || []).find((e) => String(e.body).includes(msgText)) || null;
    }, { message: 'Node A did not receive Bob message in /v1/events/pending' });

    assert.equal(pendingEv.author_fp, nodeB.deviceFp);
    assert.equal(
      pendingEv.author_name,
      'BobSpecialist',
      `Expected inbound event author_name 'BobSpecialist', got '${pendingEv.author_name}'`,
    );

    const deckA = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-names');
    assert.equal(deckA.status, 200, deckA.text);
    const boardMsg = (deckA.json.data.board_messages || []).find((m) => String(m.body).includes(msgText));
    assert.ok(boardMsg, 'message present in /v1/deck board_messages');
    assert.equal(boardMsg.author_fp, nodeB.deviceFp);
    assert.equal(
      boardMsg.author_name,
      'BobSpecialist',
      `Expected deck board_message author_name 'BobSpecialist', got '${boardMsg.author_name}'`,
    );
    assert.ok(
      Array.isArray(boardMsg.mentions) && boardMsg.mentions.includes(`@${nodeA.deviceFp}`),
      `Expected mentions to include @${nodeA.deviceFp}, got ${JSON.stringify(boardMsg.mentions)}`,
    );
    assert.deepEqual(boardMsg.tags, ['audit', 'sync']);
    assert.ok(
      Array.isArray(boardMsg.markers) && boardMsg.markers.some((m) => m.kind === 'done'),
      `Expected markers with kind=done, got ${JSON.stringify(boardMsg.markers)}`,
    );
    assert.equal(boardMsg.thread_id, 'thr-names-1');
    assert.equal('to_fp' in boardMsg, true, 'deck board_message missing to_fp field');

    const deckB = await nodeB.httpJson('GET', '/v1/deck?project_id=proj-names');
    assert.equal(deckB.status, 200, deckB.text);
    const sentMsg = (deckB.json.data.board_messages || []).find((m) => String(m.body).includes(msgText));
    assert.ok(sentMsg, 'sent message present in sender /v1/deck board_messages');
    assert.equal(sentMsg.to_fp, nodeA.deviceFp);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier1_area2_graph_flows_chronological_replay_stream', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    [nodeA, nodeB] = await startNodes([{ name: 'FlowA' }, { name: 'FlowB' }]);
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-flows' });

    const p1 = await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-flows',
      channel: 'general',
      text: 'flow-event-1',
    }, { requireOk: true });
    const p2 = await nodeB.toolCall('peerpact_board_post', {
      project_id: 'proj-flows',
      channel: 'general',
      text: 'flow-event-2',
    }, { requireOk: true });
    const t3 = await nodeA.toolCall('peerpact_task_propose', {
      project_id: 'proj-flows',
      title: 'flow-task-3',
      assigned_to: nodeB.deviceFp,
    }, { requireOk: true });

    const flows = await waitFor(async () => {
      const g = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-flows&limit=50');
      const list = g.json?.data?.flows || [];
      const has1 = list.some((f) => f.ref_id === p1.data.msg_id);
      const has2 = list.some((f) => f.ref_id === p2.data.msg_id);
      const has3 = list.some((f) => f.ref_id === t3.data.task_id);
      return has1 && has2 && has3 ? list : null;
    }, { message: 'graph.flows did not capture all 3 chronological events' });

    for (let i = 0; i < flows.length; i += 1) {
      const f = flows[i];
      assert.equal(typeof f.id, 'string');
      assert.equal(typeof f.seq, 'number');
      assert.equal(typeof f.ts_ms, 'number');
      assert.equal(typeof f.kind, 'string');
      assert.equal(typeof f.from_fp, 'string');
      assert.equal(typeof f.from_name, 'string');
      assert.equal(typeof f.summary, 'string');
      if (i > 0) {
        assert.ok(
          flows[i].ts_ms >= flows[i - 1].ts_ms,
          `flows must be chronologically ordered: ${flows[i - 1].ts_ms} -> ${flows[i].ts_ms}`,
        );
      }
    }
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});
