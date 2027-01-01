import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, signedFetch, wsClient, sleep, waitFor } from './helpers.js';

async function clientOn(col, channels = ['chat.1']) {
  const tk = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'test-' + col.port, channels });
  assert.equal(tk.status, 200, JSON.stringify(tk.data));
  const c = wsClient(col.base.replace('http', 'ws') + '/ws?ticket=' + encodeURIComponent(tk.data.ticket));
  await c.opened;
  await c.next((m) => m.op === 'welcome');
  c.send({ op: 'subscribe', channels });
  const sub = await c.next((m) => m.op === 'subscribed');
  assert.deepEqual(sub.channels, channels);
  return c;
}

function readyNodes(col) {
  return [...col.cluster.links.values()].filter((l) => l.state === 'ready').length;
}

test('cluster: mesh relays events, dedupes, stays encrypted', async (t) => {
  const A = await startServer({ COL_NODE_ID: 'node-a', COL_CLUSTER_ID: 'test-cluster' });
  const B = await startServer({ COL_NODE_ID: 'node-b', COL_CLUSTER_ID: 'test-cluster', COL_PEERS: 'ws://127.0.0.1:' + A.port + '/cluster' });
  const C = await startServer({ COL_NODE_ID: 'node-c', COL_CLUSTER_ID: 'test-cluster', COL_PEERS: 'ws://127.0.0.1:' + A.port + '/cluster,ws://127.0.0.1:' + B.port + '/cluster' });
  t.after(async () => { await C.close(); await B.close(); await A.close(); });

  await waitFor(() => readyNodes(A) >= 2 && readyNodes(B) >= 2 && readyNodes(C) >= 2, 8000);
  const st = await signedFetch(A, 'GET', '/api/v1/cluster');
  assert.equal(st.data.ok, true); assert.equal(st.data.id, 'test-cluster');
  const nodes = st.data.nodes.map((n) => n.node).sort();
  assert.deepEqual(nodes, ['node-b', 'node-c']);

  const ca = await clientOn(A);
  const cb = await clientOn(B);
  const cc = await clientOn(C);
  try {
    const id = 'mesh-' + Date.now();
    const pub = await signedFetch(A, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: { text: 'from A' }, id });
    assert.equal(pub.status, 200); assert.equal(pub.data.delivered.local, 1);
    assert.equal(pub.data.delivered.peers, 2);
    const [ea, eb, ec] = await Promise.all([ca, cb, cc].map((c) => c.next((m) => m.op === 'event' && m.id === id, 4000)));
    for (const e of [ea, eb, ec]) { assert.equal(e.channel, 'chat.1'); assert.deepEqual(e.data, { text: 'from A' }); }
    assert.equal(ea.node, 'node-a');
    // 环回与重复路径不应产生第二次投递
    await sleep(400);
    for (const c of [ca, cb, cc]) assert.equal(c.queue.filter((m) => m.id === id).length, 0);

    // 从中间节点发布，两端都能收到
    const id2 = 'mesh-' + Date.now() + '-b';
    await signedFetch(B, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: { text: 'from B' }, id: id2 });
    await Promise.all([ca, cb, cc].map((c) => c.next((m) => m.op === 'event' && m.id === id2, 4000)));
    await sleep(300);
    for (const c of [ca, cb, cc]) assert.equal(c.queue.filter((m) => m.id === id2).length, 0);
  } finally {
    ca.ws.close(); cb.ws.close(); cc.ws.close();
  }
});

test('cluster: wrong secret is rejected', async (t) => {
  const A = await startServer({ COL_NODE_ID: 'node-a2' });
  const D = await startServer({ COL_NODE_ID: 'node-d', COL_CLUSTER_SECRET: 'another-cluster-secret-1234567890', COL_PEERS: 'ws://127.0.0.1:' + A.port + '/cluster' });
  t.after(async () => { await D.close(); await A.close(); });
  await sleep(800);
  assert.equal(readyNodes(A), 0);
  assert.equal(readyNodes(D), 0);
  // 恶意节点也不能往集群里灌事件
  const ca = await clientOn(A);
  const bad = await signedFetch(D, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x.y', data: { evil: true } });
  assert.equal(bad.status, 200);
  await sleep(200);
  assert.equal(ca.queue.filter((m) => m.op === 'event').length, 0);
  ca.ws.close();
});

test('cluster: unauthenticated raw frames are closed', async (t) => {
  const A = await startServer({ COL_NODE_ID: 'node-a3' });
  t.after(() => A.close());
  const raw = wsClient('ws://127.0.0.1:' + A.port + '/cluster');
  await raw.opened;
  raw.send({ op: 'hello', v: 1, cluster: 'lightgroup', node: 'evil', ts: Math.floor(Date.now() / 1000), nonce: 'nonce-12345678', sig: 'forged' });
  await waitFor(() => raw.isClosed(), 3000);
  assert.equal(raw.isClosed().code, 4401);
  assert.equal(readyNodes(A), 0);

  // 握手成功但之后发明文事件（不是 seal）也会被断开
  const B = await startServer({ COL_NODE_ID: 'node-b3', COL_PEERS: 'ws://127.0.0.1:' + A.port + '/cluster' });
  try {
    await waitFor(() => readyNodes(A) >= 1 && readyNodes(B) >= 1, 5000);
    const link = [...A.cluster.links.values()].find((l) => l.state === 'ready');
    link.ws.send(JSON.stringify({ op: 'event', channel: 'chat.1', event: 'x.y', data: {} }));
    await waitFor(() => readyNodes(A) === 0, 3000);
  } finally { await B.close(); }
});

test('cluster: status reports node and peers', async () => {
  const A = await startServer({ COL_NODE_ID: 'node-a4', COL_PEERS: 'ws://127.0.0.1:1/cluster' });
  try {
    const st = await signedFetch(A, 'GET', '/api/v1/cluster');
    assert.deepEqual(st.data.peers, ['ws://127.0.0.1:1/cluster']);
    assert.equal(st.data.node, 'node-a4');
  } finally { await A.close(); }
});
