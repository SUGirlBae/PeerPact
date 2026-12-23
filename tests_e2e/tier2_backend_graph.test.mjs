// Tier 2 (Boundary / Negative): Area 1 (Member Tags & Sync) + Area 2 (Swarm Node Graph & /v1/deck).
// Strictly opaque-box boundary, validation, auth, spoof, offline, and boundedness tests.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';

import {
  pairTwoNodes,
  rawHttp,
  sleep,
  startNode,
  waitFor,
} from './lib/harness.mjs';

// ============================================================================
// Area 1: Member Tags & Sync — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area1_rejects_invalid_tag_formats_without_corrupting_existing_tags', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'TagValNode' });
    const seed = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-val', tags: ['valid-one', 'ns:two'] },
    });
    assert.equal(seed.status, 200, seed.text);
    assert.equal(seed.json?.ok, true, seed.text);

    // Invalid tag payloads must be explicitly rejected without corrupting existing tags.
    const invalidCases = [
      ['bad space'],
      ['ctrl\x01char'],
      ['bad$symbol'],
      ['-leading-dash'],
      [':leading-colon'],
      [''],
      ['a'.repeat(33)],
    ];

    for (const badTags of invalidCases) {
      const res = await node.httpJson('POST', '/v1/members/tags', {
        body: { project_id: 'proj-val', tags: badTags },
      });
      const rejected = res.status === 200 && res.json?.ok === false && res.json?.error?.code === 'consent_required';
      assert.equal(
        rejected,
        true,
        `Expected rejection for invalid tags ${JSON.stringify(badTags)}, got HTTP ${res.status}: ${res.text}`,
      );
    }

    // Verify existing baseline tags remained intact.
    const status = await node.toolCall('peerpact_status', { project_id: 'proj-val' }, { requireOk: true });
    assert.deepEqual(status.data.local_tags, ['ns:two', 'valid-one']);
  } finally {
    if (node) await node.stop();
  }
});

test('tier2_area1_enforces_max_16_tags_per_project_and_fingerprint', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'TagCapNode' });
    const sixteen = Array.from({ length: 16 }, (_, i) => `tag-${String(i).padStart(2, '0')}`);
    const ok16 = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-cap', tags: sixteen },
    });
    assert.equal(ok16.status, 200, ok16.text);
    assert.equal(ok16.json?.ok, true, ok16.text);
    assert.equal(ok16.json.data.tags.length, 16);

    // Adding a 17th tag must fail cleanly.
    const add17 = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-cap', add: ['tag-16'] },
    });
    assert.equal(
      add17.status === 200 && add17.json?.ok === false && add17.json?.error?.code === 'consent_required',
      true,
      `Expected 17th tag add to be rejected, got HTTP ${add17.status}: ${add17.text}`,
    );

    // Replacing with 17 tags must also fail cleanly.
    const set17 = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-cap', tags: [...sixteen, 'tag-16'] },
    });
    assert.equal(
      set17.status === 200 && set17.json?.ok === false && set17.json?.error?.code === 'consent_required',
      true,
      `Expected 17 tags set to be rejected, got HTTP ${set17.status}: ${set17.text}`,
    );

    // Existing 16 tags remain uncorrupted.
    const st = await node.toolCall('peerpact_status', { project_id: 'proj-cap' }, { requireOk: true });
    assert.deepEqual(st.data.local_tags, sixteen);
  } finally {
    if (node) await node.stop();
  }
});

test('tier2_area1_auth_and_spoof_boundaries_prevent_unauthorized_or_forged_tag_mutations', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'AuthA' });
    nodeB = await startNode({ name: 'AuthB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-sec' });
    const bSet = await nodeB.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-sec', tags: ['legit-b'] },
    });
    assert.equal(bSet.status, 200, bSet.text);

    await waitFor(async () => {
      const l = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-sec' }, { requireOk: true });
      const b = l.data.peers.find((p) => p.fingerprint === nodeB.deviceFp);
      return b && (b.self_tags || []).includes('legit-b') ? b : null;
    }, { message: 'Node A never synced legit-b from B' });

    // 1. Missing/wrong control.token and forbidden Host on POST /v1/members/tags.
    const noAuth = await nodeA.httpJson('POST', '/v1/members/tags', {
      omitAuth: true,
      body: { project_id: 'proj-sec', tags: ['unauthed'] },
    });
    assert.equal(noAuth.status, 401, noAuth.text);

    const wrongAuth = await nodeA.httpJson('POST', '/v1/members/tags', {
      token: 'wrong-control-token',
      body: { project_id: 'proj-sec', tags: ['wrong-tok'] },
    });
    assert.equal(wrongAuth.status, 401, wrongAuth.text);

    const badHost = await rawHttp(nodeA.baseUrl, 'POST', '/v1/members/tags', {
      headers: {
        host: 'evil.example:8787',
        authorization: `Bearer ${nodeA.token}`,
      },
      body: { project_id: 'proj-sec', tags: ['evil-host'] },
    });
    assert.equal(badHost.status, 403, badHost.text);

    // 2. Coordinator annotating local_tags on B cannot overwrite B's authoritative self_tags.
    const coord = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-sec', fingerprint: nodeB.deviceFp, tags: ['coord-label'] },
    });
    assert.equal(coord.status, 200, coord.text);
    assert.deepEqual(coord.json.data.self_tags, ['legit-b']);
    assert.deepEqual(coord.json.data.local_tags, ['coord-label']);

    const bStatus = await nodeB.toolCall('peerpact_status', { project_id: 'proj-sec' }, { requireOk: true });
    assert.deepEqual(bStatus.data.local_tags, ['legit-b']);

    // 3. Forged/tampered SealedFrame claiming sender=nodeB sent to nodeA peerPort is rejected.
    const forgedFrame = JSON.stringify({
      header: {
        version: 1,
        sender: nodeB.deviceFp,
        recipient: nodeA.deviceFp,
        kind: 'telemetry',
        seq: 9999,
        sent_at_ms: Date.now(),
        project_id: 'proj-sec',
      },
      direction_tag: 0,
      counter: 9999,
      signature: '00'.repeat(64),
      ciphertext: 'deadbeef'.repeat(8),
    });
    const frameBytes = Buffer.from(forgedFrame, 'utf8');
    const lenPrefix = Buffer.alloc(4);
    lenPrefix.writeUInt32BE(frameBytes.length, 0);

    const wireReply = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: nodeA.peerPort }, () => {
        sock.write(Buffer.concat([lenPrefix, frameBytes]));
      });
      const chunks = [];
      sock.setTimeout(3_000, () => {
        sock.destroy();
        reject(new Error('peer socket ack timed out'));
      });
      sock.on('data', (d) => {
        chunks.push(d);
        const buf = Buffer.concat(chunks);
        if (buf.length >= 4) {
          const ackLen = buf.readUInt32BE(0);
          if (buf.length >= 4 + ackLen) {
            const ack = JSON.parse(buf.subarray(4, 4 + ackLen).toString('utf8'));
            sock.destroy();
            resolve(ack);
          }
        }
      });
      sock.on('error', reject);
    });
    assert.equal(wireReply.ok, false, `Forged wire frame must be rejected: ${JSON.stringify(wireReply)}`);

    const afterSpoof = await nodeA.toolCall('peerpact_peer_list', { project_id: 'proj-sec' }, { requireOk: true });
    const bAfter = afterSpoof.data.peers.find((p) => p.fingerprint === nodeB.deviceFp);
    assert.deepEqual(bAfter.self_tags, ['legit-b']);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area1_empty_duplicate_tags_and_idempotent_remove', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'TagIdemNode' });
    // Uppercase normalization + deduplication.
    const dupRes = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-idem', tags: ['Rust', 'rust', 'API', 'api'] },
    });
    assert.equal(dupRes.status, 200, dupRes.text);
    assert.equal(dupRes.json?.ok, true, dupRes.text);
    assert.deepEqual(dupRes.json.data.tags, ['api', 'rust']);

    // Idempotent remove of non-existent tags succeeds without corrupting existing tags.
    const remAbsent = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-idem', remove: ['does-not-exist', 'also-absent'] },
    });
    assert.equal(remAbsent.status, 200, remAbsent.text);
    assert.equal(remAbsent.json?.ok, true, remAbsent.text);
    assert.deepEqual(remAbsent.json.data.tags, ['api', 'rust']);

    // Whitespace-only tag rejected cleanly.
    const wsReject = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-idem', add: ['   '] },
    });
    assert.equal(wsReject.status, 200, wsReject.text);
    assert.equal(wsReject.json?.ok, false, wsReject.text);
    assert.equal(wsReject.json?.error?.code, 'consent_required', wsReject.text);

    // Explicit empty tags array clears tags cleanly.
    const cleared = await node.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-idem', tags: [] },
    });
    assert.equal(cleared.status, 200, cleared.text);
    assert.deepEqual(cleared.json.data.tags, []);
  } finally {
    if (node) await node.stop();
  }
});

test('tier2_area1_project_isolation_prevents_tag_leakage_across_projects', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'IsoA' });
    nodeB = await startNode({ name: 'IsoB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-alpha' });

    const setAlpha = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-alpha', tags: ['alpha-only-tag'] },
    });
    assert.equal(setAlpha.status, 200, setAlpha.text);
    const setPeerAlpha = await nodeA.httpJson('POST', '/v1/members/tags', {
      body: { project_id: 'proj-alpha', fingerprint: nodeB.deviceFp, tags: ['peer-alpha-tag'] },
    });
    assert.equal(setPeerAlpha.status, 200, setPeerAlpha.text);

    // Querying proj-beta must NOT expose any tags or peers from proj-alpha.
    const statusBeta = await nodeA.toolCall('peerpact_status', { project_id: 'proj-beta' }, { requireOk: true });
    assert.deepEqual(statusBeta.data.local_tags, []);

    const peersBeta = await nodeA.toolCall('peerpact_peer_list', {
      project_id: 'proj-beta',
      include_self: true,
    }, { requireOk: true });
    assert.deepEqual(peersBeta.data.peers, []);
    assert.deepEqual(peersBeta.data.self_node.tags, []);

    const deckBeta = await nodeA.httpJson('GET', '/v1/deck?project_id=proj-beta');
    assert.equal(deckBeta.status, 200, deckBeta.text);
    assert.deepEqual(deckBeta.json.data.local_node.tags, []);
    assert.deepEqual(deckBeta.json.data.peers, []);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

// ============================================================================
// Area 2: Swarm Graph & /v1/deck — >= 5 Boundary/Negative Tests
// ============================================================================

test('tier2_area2_unauthenticated_and_forbidden_host_origin_rejected_on_graph_and_deck', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'AuthGraphNode' });
    for (const endpoint of ['/v1/graph?project_id=default', '/v1/deck?project_id=default']) {
      const noToken = await rawHttp(node.baseUrl, 'GET', endpoint, {
        headers: { host: `127.0.0.1:${node.mcpPort}` },
      });
      assert.equal(noToken.status, 401, `${endpoint} without token expected 401, got ${noToken.status}`);

      const emptyBearer = await rawHttp(node.baseUrl, 'GET', endpoint, {
        headers: {
          host: `127.0.0.1:${node.mcpPort}`,
          authorization: 'Bearer ',
        },
      });
      assert.equal(emptyBearer.status, 401, `${endpoint} empty Bearer expected 401, got ${emptyBearer.status}`);

      const wrongToken = await rawHttp(node.baseUrl, 'GET', endpoint, {
        headers: {
          host: `127.0.0.1:${node.mcpPort}`,
          authorization: 'Bearer wrong-token-1234',
        },
      });
      assert.equal(wrongToken.status, 401, `${endpoint} wrong token expected 401, got ${wrongToken.status}`);

      const evilHost = await rawHttp(node.baseUrl, 'GET', endpoint, {
        headers: {
          host: 'evil.example:8787',
          authorization: `Bearer ${node.token}`,
        },
      });
      assert.equal(evilHost.status, 403, `${endpoint} bad host expected 403, got ${evilHost.status}`);

      const evilOrigin = await rawHttp(node.baseUrl, 'GET', endpoint, {
        headers: {
          host: `127.0.0.1:${node.mcpPort}`,
          origin: 'https://evil.example',
          authorization: `Bearer ${node.token}`,
        },
      });
      assert.equal(evilOrigin.status, 403, `${endpoint} bad origin expected 403, got ${evilOrigin.status}`);
    }
  } finally {
    if (node) await node.stop();
  }
});

test('tier2_area2_unknown_project_id_returns_self_only_graph_with_zero_cross_project_leakage', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'KnownA' });
    nodeB = await startNode({ name: 'KnownB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-known' });
    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-known',
      channel: 'secret',
      text: 'Confidential proj-known payload',
    }, { requireOk: true });

    const res = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-nonexistent-xyz');
    assert.equal(res.status, 200, res.text);
    assert.equal(res.json?.ok, true, res.text);
    const g = res.json.data;
    assert.equal(g.project_id, 'proj-nonexistent-xyz');
    assert.equal(g.self_fp, nodeA.deviceFp);
    assert.ok(g.stats.total_nodes >= 1);
    assert.equal(g.nodes.length, 1, `Expected self-only node, got ${JSON.stringify(g.nodes)}`);
    assert.equal(g.nodes[0].id, nodeA.deviceFp);
    assert.equal(g.nodes[0].is_self, true);
    assert.deepEqual(g.edges, []);
    assert.deepEqual(g.flows, []);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area2_query_parameter_bounds_handle_zero_and_huge_limits', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'BoundsNode' });
    const m1 = await node.toolCall('peerpact_board_post', {
      project_id: 'proj-bounds',
      text: 'msg 1',
    }, { requireOk: true });
    const m2 = await node.toolCall('peerpact_board_post', {
      project_id: 'proj-bounds',
      text: 'msg 2',
    }, { requireOk: true });

    await sleep(120);

    // window_ms=0 is unbounded, limit=0 clamps to 1 (returns most recent activity m2).
    const zeroBounds = await node.httpJson('GET', '/v1/graph?project_id=proj-bounds&window_ms=0&limit=0');
    assert.equal(zeroBounds.status, 200, zeroBounds.text);
    assert.equal(zeroBounds.json?.ok, true, zeroBounds.text);
    assert.equal(zeroBounds.json.data.flows.length, 1, `Expected 1 flow for limit=0, got: ${zeroBounds.text}`);
    assert.equal(zeroBounds.json.data.flows[0].ref_id, m2.data.msg_id);

    // window_ms=10 after 120ms sleep filters out older activity completely.
    const narrowWindow = await node.httpJson('GET', '/v1/graph?project_id=proj-bounds&window_ms=10&limit=10');
    assert.equal(narrowWindow.status, 200, narrowWindow.text);
    assert.equal(narrowWindow.json?.ok, true, narrowWindow.text);
    assert.equal(narrowWindow.json.data.flows.length, 0, `Expected 0 flows outside 10ms window, got: ${narrowWindow.text}`);

    // Huge bounds safely return both m1 and m2 without overflow.
    const hugeBounds = await node.httpJson(
      'GET',
      '/v1/graph?project_id=proj-bounds&window_ms=999999999999&limit=99999999',
    );
    assert.equal(hugeBounds.status, 200, hugeBounds.text);
    assert.equal(hugeBounds.json?.ok, true, hugeBounds.text);
    const hugeFlows = hugeBounds.json.data.flows;
    assert.ok(hugeFlows.length >= 2, `Expected >= 2 flows for huge bounds, got ${hugeFlows.length}`);
    assert.ok(hugeFlows.some((f) => f.ref_id === m1.data.msg_id), 'hugeBounds missing m1');
    assert.ok(hugeFlows.some((f) => f.ref_id === m2.data.msg_id), 'hugeBounds missing m2');
  } finally {
    if (node) await node.stop();
  }
});

test('tier2_area2_offline_peer_updates_graph_online_state_and_outbox_pending', async () => {
  let nodeA = null;
  let nodeB = null;
  try {
    nodeA = await startNode({ name: 'StayUpA' });
    nodeB = await startNode({ name: 'StopB' });
    await pairTwoNodes(nodeA, nodeB, { projectId: 'proj-offline' });
    // Shut down B and confirm A queues into outbox.
    await nodeB.stop();

    await nodeA.toolCall('peerpact_board_post', {
      project_id: 'proj-offline',
      channel: 'general',
      text: 'queued while B is offline',
    }, { requireOk: true });

    const graph = await waitFor(async () => {
      const r = await nodeA.httpJson('GET', '/v1/graph?project_id=proj-offline');
      if (r.status !== 200 || !r.json?.ok) return null;
      const g = r.json.data;
      const peerB = (g.nodes || []).find((n) => n.id === nodeB.deviceFp);
      return peerB && peerB.outbox_pending >= 1 ? g : null;
    }, { message: 'Graph did not reflect outbox_pending >= 1 for offline peer B' });

    const peerBNode = graph.nodes.find((n) => n.id === nodeB.deviceFp);
    assert.ok(peerBNode, 'peerBNode missing from graph.nodes');
    assert.equal(peerBNode.online, false);
    assert.ok(peerBNode.outbox_pending >= 1);
    assert.equal(peerBNode.transport_path, 'offline_outbox');
    assert.ok(graph.stats.outbox_pending_total >= 1);
  } finally {
    if (nodeA) await nodeA.stop();
    if (nodeB) await nodeB.stop();
  }
});

test('tier2_area2_flow_event_ring_buffer_bounded_and_chronological_under_burst', async () => {
  let node = null;
  try {
    node = await startNode({ name: 'BurstNode' });
    // Drive > 512 real FlowEvent ring entries (550 POST /v1/members/tags calls with sync=false)
    // plus 1 task_propose so heterogeneous sources (flow:*, audit:*, task:*) coexist.
    for (let i = 0; i < 550; i += 1) {
      const tagRes = await node.httpJson('POST', '/v1/members/tags', {
        body: { project_id: 'proj-burst', tags: [`b-${i % 10}`], sync: false },
      });
      assert.equal(tagRes.status, 200, `Burst tag #${i} failed: ${tagRes.text}`);
      assert.equal(tagRes.json?.ok, true, tagRes.text);
    }
    const taskRes = await node.toolCall('peerpact_task_propose', {
      project_id: 'proj-burst',
      title: 'burst-final-task',
    }, { requireOk: true });

    const capped50 = await node.httpJson('GET', '/v1/graph?project_id=proj-burst&limit=50');
    assert.equal(capped50.status, 200, capped50.text);
    assert.equal(capped50.json?.ok, true, capped50.text);
    assert.equal(capped50.json.data.flows.length, 50, `Expected exactly 50 flows for limit=50, got ${capped50.json.data.flows.length}`);

    const huge = await node.httpJson('GET', '/v1/graph?project_id=proj-burst&limit=10000');
    assert.equal(huge.status, 200, huge.text);
    assert.equal(huge.json?.ok, true, huge.text);
    const flows = huge.json.data.flows || [];
    assert.equal(flows.length, 500, `Expected MAX_FLOW_LIMIT=500 bounded flows, got ${flows.length}`);
    assert.equal(flows.some((f) => f.id === 'flow:1'), false, 'Earliest ring entry flow:1 must be evicted');
    assert.ok(flows.some((f) => f.ref_id === taskRes.data.task_id), 'Task entry missing from burst graph.flows');
    assert.ok(flows.some((f) => f.id === 'flow:550'), 'Latest ring entry flow:550 missing from graph.flows');

    // Exact graph.rs comparator: ts_ms ASC, tie-break seq ASC, tie-break id ASC.
    for (let i = 1; i < flows.length; i += 1) {
      const prev = flows[i - 1];
      const curr = flows[i];
      const inOrder = curr.ts_ms > prev.ts_ms
        || (curr.ts_ms === prev.ts_ms && (curr.seq > prev.seq || (curr.seq === prev.seq && curr.id >= prev.id)));
      assert.ok(
        inOrder,
        `Flows order violation at ${i}: prev=${JSON.stringify(prev)} curr=${JSON.stringify(curr)}`,
      );
    }

    // Ring subset proves >512 eviction occurred and FlowEvent seq strictly increases.
    const ringFlows = flows.filter((f) => f.id.startsWith('flow:'));
    assert.ok(ringFlows.length > 0, 'Expected flow:* ring entries in burst snapshot');
    assert.ok(
      ringFlows[0].seq > 30,
      `Expected >512 ring eviction (first retained flow seq > 30), got ${ringFlows[0].seq} (${ringFlows[0].id})`,
    );
    for (let i = 1; i < ringFlows.length; i += 1) {
      assert.ok(
        ringFlows[i].seq > ringFlows[i - 1].seq,
        `Ring flow seq must strictly increase: ${ringFlows[i - 1].seq} -> ${ringFlows[i].seq}`,
      );
    }
  } finally {
    if (node) await node.stop();
  }
});
