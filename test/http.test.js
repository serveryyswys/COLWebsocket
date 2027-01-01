import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { startServer, signedFetch, makeSigned, wsClient, sleep, waitFor } from './helpers.js';
import { seal, makeTicket, AAD_PUBLISH } from '../src/crypto.js';

function rawGet(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: 'GET', headers }, (res) => {
      let body = ''; res.on('data', (c) => (body += c)); res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject); req.end();
  });
}

test('HTTP API', async (t) => {
  const col = await startServer();
  t.after(() => col.close());

  await t.test('health and info', async () => {
    const h = await (await fetch(col.base + '/healthz')).json();
    assert.equal(h.ok, true); assert.equal(h.service, 'COLWebsocket'); assert.equal(h.version, '1.0.0');
    assert.equal(h.clients, 0); assert.equal(h.cluster.enabled, false);
    const info = await (await fetch(col.base + '/api/v1/info')).json();
    assert.equal(info.license, 'Apache-2.0'); assert.equal(info.protocol, 1);
    assert.equal(info.limits.maxPayload, 65536); assert.equal(info.limits.maxChannelsPerTicket, 256);
    assert.match(info.wss, /^ws:\/\/127\.0\.0\.1:\d+\/ws$/);
    const rootInfo = await (await fetch(col.base + '/')).json();
    assert.equal(rootInfo.service, 'COLWebsocket');
    const res = await fetch(col.base + '/api/v1/nope');
    assert.equal(res.status, 404);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  await t.test('signed publish and idempotency', async () => {
    const r = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: { text: 'hi' }, id: 'evt-12345678' });
    assert.equal(r.status, 200); assert.equal(r.data.ok, true); assert.equal(r.data.id, 'evt-12345678');
    assert.deepEqual(r.data.delivered, { local: 0, peers: 0 });
    const dup = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: { text: 'hi' }, id: 'evt-12345678' });
    assert.equal(dup.status, 200); assert.equal(dup.data.duplicate, true);
    const gen = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: {} });
    assert.equal(gen.data.ok, true); assert.match(gen.data.id, /^[0-9a-f-]{36}$/);
  });

  await t.test('signature errors', async () => {
    const noSig = await fetch(col.base + '/api/v1/publish', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    assert.equal(noSig.status, 401); assert.equal((await noSig.json()).error.code, 'missing_signature');

    const body = JSON.stringify({ channel: 'chat.1', event: 'x.y', data: {} });
    const s = makeSigned(col, 'POST', '/api/v1/publish', body);
    const tampered = await fetch(col.base + '/api/v1/publish', { method: 'POST', headers: { 'x-col-timestamp': String(s.ts), 'x-col-nonce': s.nonce, 'x-col-signature': s.sig, 'content-type': 'application/json' }, body: body.replace('x.y', 'x.z') });
    assert.equal(tampered.status, 401); assert.equal((await tampered.json()).error.code, 'bad_signature');

    const old = Math.floor(Date.now() / 1000) - 10000;
    const oldNonce = 'oldnonce12345678';
    const oldSig = (await import('../src/crypto.js')).signRequest(col.keys.apiMac, 'POST', '/api/v1/publish', old, oldNonce, body);
    const stale = await fetch(col.base + '/api/v1/publish', { method: 'POST', headers: { 'x-col-timestamp': String(old), 'x-col-nonce': oldNonce, 'x-col-signature': oldSig, 'content-type': 'application/json' }, body });
    assert.equal(stale.status, 401); assert.equal((await stale.json()).error.code, 'stale_timestamp');

    // 同一个 nonce 第二次就是重放
    const headers = { 'x-col-timestamp': String(s.ts), 'x-col-nonce': s.nonce, 'x-col-signature': s.sig, 'content-type': 'application/json' };
    const first = await fetch(col.base + '/api/v1/publish', { method: 'POST', headers, body });
    assert.equal(first.status, 200);
    const second = await fetch(col.base + '/api/v1/publish', { method: 'POST', headers, body });
    assert.equal(second.status, 401); assert.equal((await second.json()).error.code, 'replay');
  });

  await t.test('publish validation', async () => {
    const badChannel = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'bad channel!', event: 'x.y', data: {} });
    assert.equal(badChannel.status, 400); assert.equal(badChannel.data.error.code, 'bad_channel');
    const badEvent = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x y', data: {} });
    assert.equal(badEvent.status, 400); assert.equal(badEvent.data.error.code, 'bad_event');
    const badId = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x.y', data: {}, id: 'short' });
    assert.equal(badId.status, 400); assert.equal(badId.data.error.code, 'bad_id');
    const noChannel = await signedFetch(col, 'POST', '/api/v1/publish', { event: 'x.y' });
    assert.equal(noChannel.status, 400);
  });

  await t.test('sealed publish', async () => {
    const inner = JSON.stringify({ channel: 'chat.1', event: 'sealed.evt', data: { n: 7 } });
    const r = await signedFetch(col, 'POST', '/api/v1/publish', { sealed: seal(col.keys.payload, inner, AAD_PUBLISH) });
    assert.equal(r.status, 200); assert.equal(r.data.ok, true);
    const wrong = seal(col.keys.clusterEnc, inner, AAD_PUBLISH);
    const r2 = await signedFetch(col, 'POST', '/api/v1/publish', { sealed: wrong });
    assert.equal(r2.status, 400); assert.equal(r2.data.error.code, 'bad_seal');
  });

  await t.test('ticket + websocket subscribe + delivery', async () => {
    const tk = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u_1', channels: ['chat.1', 'user.*'], ttl: 120 });
    assert.equal(tk.status, 200); assert.equal(tk.data.ok, true); assert.equal(typeof tk.data.ticket, 'string');
    assert.ok(tk.data.expiresAt > Date.now() / 1000);
    assert.deepEqual(tk.data.channels, ['chat.1', 'user.*']);
    const client = wsClient(col.base.replace('http', 'ws') + '/ws?ticket=' + encodeURIComponent(tk.data.ticket));
    await client.opened;
    const welcome = await client.next((m) => m.op === 'welcome');
    assert.equal(welcome.service, 'COLWebsocket'); assert.equal(welcome.sub, 'u_1');
    assert.deepEqual(welcome.channels, ['chat.1', 'user.*']);
    assert.equal(typeof welcome.heartbeatMs, 'number');
    client.send({ op: 'subscribe', channels: ['chat.1', 'chat.2'] });
    const sub = await client.next((m) => m.op === 'subscribed');
    assert.deepEqual(sub.channels, ['chat.1']); assert.deepEqual(sub.forbidden, ['chat.2']);
    client.send({ op: 'subscribe', channels: ['user.42'] });
    const sub2 = await client.next((m) => m.op === 'subscribed');
    assert.deepEqual(sub2.channels, ['user.42']);
    client.send({ op: 'ping', t: 123 });
    const pong = await client.next((m) => m.op === 'pong');
    assert.equal(pong.t, 123);
    // 发布 → 收到事件
    const id = 'ws-evt-' + crypto.randomBytes(6).toString('hex');
    const pub = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: { text: 'hello' }, id });
    assert.equal(pub.data.delivered.local, 1);
    const ev = await client.next((m) => m.op === 'event');
    assert.equal(ev.id, id); assert.equal(ev.channel, 'chat.1'); assert.equal(ev.event, 'message.new'); assert.deepEqual(ev.data, { text: 'hello' });
    // 通配前缀匹配 user.*
    await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'user.42', event: 'notice', data: { n: 1 } });
    const ev2 = await client.next((m) => m.op === 'event' && m.channel === 'user.42');
    assert.equal(ev2.event, 'notice');
    // 没订阅的频道收不到
    await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.2', event: 'message.new', data: {} });
    await sleep(150);
    assert.equal(client.queue.some((m) => m.channel === 'chat.2'), false);
    // 退订后也收不到
    client.send({ op: 'unsubscribe', channels: ['chat.1'] });
    await client.next((m) => m.op === 'unsubscribed');
    await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'message.new', data: {} });
    await sleep(150);
    assert.equal(client.queue.some((m) => m.channel === 'chat.1'), false);
    client.send({ op: 'bogus' });
    const err = await client.next((m) => m.op === 'error');
    assert.equal(err.code, 'bad_op');
    client.ws.close();
    await waitFor(() => col.hub.size === 0);
  });

  await t.test('websocket auth failures', async () => {
    const noTicket = wsClient(col.base.replace('http', 'ws') + '/ws');
    await assert.rejects(noTicket.opened, (e) => e.statusCode === 401);
    const now = Math.floor(Date.now() / 1000);
    const expired = makeTicket(col.keys.ticket, { sub: 'u_1', ch: ['chat.1'], iat: now - 500, exp: now - 10, n: 'n12345678' });
    const c2 = wsClient(col.base.replace('http', 'ws') + '/ws?ticket=' + encodeURIComponent(expired));
    await assert.rejects(c2.opened, (e) => e.statusCode === 401);
    const forged = makeTicket(Buffer.alloc(32, 1), { sub: 'u_1', ch: ['chat.1'], iat: now, exp: now + 100, n: 'n12345678' });
    const c3 = wsClient(col.base.replace('http', 'ws') + '/ws?ticket=' + encodeURIComponent(forged));
    await assert.rejects(c3.opened, (e) => e.statusCode === 401);
    const ok = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u_1', channels: ['chat.1'] });
    const good = wsClient(col.base.replace('http', 'ws') + '/ws?ticket=' + encodeURIComponent(ok.data.ticket));
    await good.opened; await good.next((m) => m.op === 'welcome');
    good.ws.close();
  });

  await t.test('ticket validation', async () => {
    const a = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u 1', channels: ['chat.1'] });
    assert.equal(a.status, 400); assert.equal(a.data.error.code, 'bad_sub');
    const b = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u_1', channels: [] });
    assert.equal(b.status, 400); assert.equal(b.data.error.code, 'bad_channels');
    const c = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u_1', channels: ['bad channel'] });
    assert.equal(c.status, 400);
    const d = await signedFetch(col, 'POST', '/api/v1/ticket', { sub: 'u_1', channels: ['chat.1'], ttl: 99999 });
    assert.equal(d.status, 200); assert.ok(d.data.expiresAt - Date.now() / 1000 <= 3601);
  });

  await t.test('signed cluster status endpoint', async () => {
    const r = await signedFetch(col, 'GET', '/api/v1/cluster');
    assert.equal(r.status, 200); assert.equal(r.data.ok, true); assert.equal(r.data.id, 'lightgroup');
    assert.deepEqual(r.data.nodes, []);
    const noSig = await fetch(col.base + '/api/v1/cluster');
    assert.equal(noSig.status, 401);
  });
});

test('host allowlist and rate limit', async (t) => {
  await t.test('allowed hosts', async () => {
    const col = await startServer({ COL_ALLOWED_HOSTS: 'ws.example.com' });
    try {
      const blocked = await fetch(col.base + '/healthz');
      assert.equal(blocked.status, 403); assert.equal((await blocked.json()).error.code, 'forbidden_host');
      const allowed = await rawGet(col.port, '/healthz', { host: 'ws.example.com' });
      assert.equal(allowed.status, 200);
      assert.equal(JSON.parse(allowed.body).ok, true);
      const wsBlocked = wsClient('ws://127.0.0.1:' + col.port + '/ws?ticket=whatever');
      await assert.rejects(wsBlocked.opened, (e) => e.statusCode === 403);
    } finally { await col.close(); }
  });
  await t.test('rate limit', async () => {
    const col = await startServer({ COL_RATE_LIMIT: '2' });
    try {
      const a = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x.y', data: {} });
      const b = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x.y', data: {} });
      const c = await signedFetch(col, 'POST', '/api/v1/publish', { channel: 'chat.1', event: 'x.y', data: {} });
      assert.equal(a.status, 200); assert.equal(b.status, 200); assert.equal(c.status, 429);
      assert.equal(c.data.error.code, 'rate_limited');
    } finally { await col.close(); }
  });
});
