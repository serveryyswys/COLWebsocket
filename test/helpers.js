import crypto from 'node:crypto';
import { WebSocket } from 'ws';
import { loadConfig } from '../src/config.js';
import { createColServer } from '../src/app.js';
import { signRequest } from '../src/crypto.js';

export const TEST_SECRET = 'test-app-secret-0123456789abcdef';
export const TEST_CLUSTER_SECRET = 'test-cluster-secret-0123456789abcdef';

export function testConfig(extra = {}) {
  return loadConfig({
    COL_APP_SECRET: TEST_SECRET, COL_CLUSTER_SECRET: TEST_CLUSTER_SECRET,
    COL_HOST: '127.0.0.1', COL_PORT: '0', COL_LOG_LEVEL: 'silent', ...extra,
  });
}

export async function startServer(extra = {}) {
  const col = createColServer(testConfig(extra));
  await col.listen(0, '127.0.0.1');
  col.port = col.address().port;
  col.base = 'http://127.0.0.1:' + col.port;
  return col;
}

export function makeSigned(col, method, path, body) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomBytes(12).toString('base64url');
  const sig = signRequest(col.keys.apiMac, method, path, ts, nonce, body);
  return { ts, nonce, sig };
}

export async function signedFetch(col, method, path, payload) {
  const body = payload === undefined ? '' : JSON.stringify(payload);
  const { ts, nonce, sig } = makeSigned(col, method, path, body);
  const headers = { 'x-col-timestamp': String(ts), 'x-col-nonce': nonce, 'x-col-signature': sig };
  if (method !== 'GET') headers['content-type'] = 'application/json';
  const res = await fetch(col.base + path, { method, headers, body: method === 'GET' ? undefined : body });
  let data = null; try { data = await res.json(); } catch {}
  return { status: res.status, data };
}

export function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

export async function waitFor(fn, timeout = 5000, interval = 40) {
  const until = Date.now() + timeout;
  let last;
  while (Date.now() < until) {
    try { last = await fn(); if (last) return last; } catch (e) { last = e; }
    await sleep(interval);
  }
  throw new Error('waitFor timeout: ' + (last instanceof Error ? last.message : JSON.stringify(last)));
}

/** 极简 WS 测试客户端：把收到的帧排进队列，next(pred) 等指定的一帧 */
export function wsClient(url) {
  const ws = new WebSocket(url);
  const queue = [];
  const waiters = [];
  let closed = null;
  ws.on('message', (d) => {
    let m; try { m = JSON.parse(String(d)); } catch { m = { raw: String(d) }; }
    const i = waiters.findIndex((w) => w.pred(m));
    if (i >= 0) { const w = waiters.splice(i, 1)[0]; clearTimeout(w.timer); w.resolve(m); } else queue.push(m);
  });
  ws.on('close', (code, reason) => { closed = { code, reason: String(reason) }; });
  const opened = new Promise((resolve, reject) => {
    ws.once('open', resolve);
    ws.once('unexpected-response', (req, res) => reject(Object.assign(new Error('http_' + res.statusCode), { statusCode: res.statusCode })));
    ws.once('error', (e) => reject(e));
  });
  opened.catch(() => {});
  function next(pred = () => true, timeout = 3000) {
    const i = queue.findIndex(pred);
    if (i >= 0) return Promise.resolve(queue.splice(i, 1)[0]);
    return new Promise((resolve, reject) => {
      const w = { pred, resolve };
      w.timer = setTimeout(() => { const j = waiters.indexOf(w); if (j >= 0) waiters.splice(j, 1); reject(new Error('ws timeout')); }, timeout);
      waiters.push(w);
    });
  }
  function send(obj) { ws.send(JSON.stringify(obj)); }
  return { ws, queue, opened, next, send, isClosed: () => closed };
}
