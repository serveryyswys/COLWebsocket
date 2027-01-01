import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { WebSocketServer } from 'ws';
import { SERVICE, VERSION } from './config.js';
import { deriveKeys, signRequest, requestCanonical, safeEqual, open, makeTicket, b64u, hmac, AAD_PUBLISH } from './crypto.js';
import { createLogger } from './log.js';
import { Hub, validChannel, validPattern } from './hub.js';
import { Gateway } from './gateway.js';
import { Cluster } from './cluster.js';

const MAX_CHANNELS_PER_TICKET = 256;
const MAX_CHANNELS_PER_REQUEST = 64;
const EVENT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$/;
const EVENT_ID_RE = /^[A-Za-z0-9_\-]{8,64}$/;
const SUB_RE = /^[A-Za-z0-9_.:@\-]{1,128}$/;

function hostnameOf(req) {
  try { return new URL('http://' + String(req.headers.host || '')).hostname.toLowerCase(); } catch { return ''; }
}

function clientIp(req, trustProxy) {
  if (trustProxy) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (fwd) return fwd;
  }
  return req.socket.remoteAddress || 'unknown';
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > limit) { done = true; const e = new Error('payload_too_large'); e.code = 'payload_too_large'; reject(e); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
    req.on('error', (e) => { if (!done) { done = true; reject(e); } });
    req.on('aborted', () => { if (!done) { done = true; reject(Object.assign(new Error('aborted'), { code: 'aborted' })); } });
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  if (res.writableEnded) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'server': 'COLWebsocket',
    ...extraHeaders,
  });
  res.end(body);
}

const fail = (code, message) => ({ ok: false, error: { code, message: message || code } });

export function createColServer(config) {
  const log = createLogger(config.logLevel);
  const keys = deriveKeys(config.appSecret, config.clusterSecret);
  const hub = new Hub();
  const gateway = new Gateway({ config, keys, hub, log });
  const cluster = new Cluster({ config, keys, hub, log });

  // 已用过的 nonce：有效期内再来就是重放
  const nonces = new Map();
  const rate = new Map();

  function pruneNonces() {
    if (nonces.size < 20000) return;
    const now = Math.floor(Date.now() / 1000);
    for (const [k, exp] of nonces) if (exp <= now) nonces.delete(k);
    if (nonces.size >= 20000) nonces.clear();
  }

  function verifySignature(req, pathname, rawBody) {
    const ts = Number(req.headers['x-col-timestamp']);
    const nonce = String(req.headers['x-col-nonce'] || '');
    const sig = String(req.headers['x-col-signature'] || '');
    if (!Number.isFinite(ts) || !nonce || !sig) return { ok: false, code: 'missing_signature' };
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(nonce)) return { ok: false, code: 'bad_nonce' };
    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - ts) > config.clockSkew) return { ok: false, code: 'stale_timestamp' };
    const expect = signRequest(keys.apiMac, req.method, pathname, ts, nonce, rawBody);
    if (!safeEqual(sig, expect)) return { ok: false, code: 'bad_signature' };
    pruneNonces();
    if (nonces.has(nonce)) return { ok: false, code: 'replay' };
    nonces.set(nonce, now + config.clockSkew * 2);
    return { ok: true };
  }

  function rateOk(ip) {
    if (config.rateLimit <= 0) return true;
    const now = Date.now();
    let slot = rate.get(ip);
    if (!slot || now - slot.start >= 60000) { slot = { start: now, count: 0 }; rate.set(ip, slot); if (rate.size > 50000) rate.clear(); }
    slot.count++;
    return slot.count <= config.rateLimit;
  }

  function publicWsUrl(req) {
    if (config.publicUrl) return config.publicUrl.replace(/^http/, 'ws') + '/ws';
    let proto = config.tlsCert ? 'wss' : 'ws';
    if (config.trustProxy && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https') proto = 'wss';
    return proto + '://' + String(req.headers.host || 'localhost') + '/ws';
  }

  async function onRequest(req, res) {
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { sendJson(res, 400, fail('bad_request', '请求地址不合法')); return; }
    const pathname = url.pathname;
    const method = String(req.method || 'GET').toUpperCase();

    if (config.allowedHosts.length && !config.allowedHosts.includes(hostnameOf(req))) {
      sendJson(res, 403, fail('forbidden_host', 'Host 不在白名单里'));
      return;
    }
    if (method === 'GET' && (pathname === '/healthz' || pathname === '/health')) {
      const ready = [...cluster.links.values()].filter((l) => l.state === 'ready').length;
      sendJson(res, 200, { ok: true, service: SERVICE, version: VERSION, node: config.nodeId, time: Date.now(), clients: hub.size, cluster: { id: config.clusterId, enabled: cluster.enabled, connected: ready } });
      return;
    }
    if (method === 'GET' && (pathname === '/' || pathname === '/api/v1/info')) {
      sendJson(res, 200, {
        ok: true, service: SERVICE, version: VERSION, license: 'Apache-2.0', protocol: 1,
        wss: publicWsUrl(req),
        cluster: { id: config.clusterId, enabled: cluster.enabled, node: config.nodeId },
        limits: { maxPayload: config.maxPayload, ticketTtl: config.ticketTtl, maxChannelsPerTicket: MAX_CHANNELS_PER_TICKET },
        endpoints: { publish: 'POST /api/v1/publish', ticket: 'POST /api/v1/ticket', cluster: 'GET /api/v1/cluster', websocket: 'GET /ws?ticket=...' },
      });
      return;
    }

    const ip = clientIp(req, config.trustProxy);
    if (!rateOk(ip)) { sendJson(res, 429, fail('rate_limited', '请求太频繁了，稍后再试'), { 'retry-after': '60' }); return; }

    if (method === 'POST' && pathname === '/api/v1/publish') {
      let raw;
      try { raw = await readBody(req, config.maxPayload + 8192); } catch (e) {
        if (e.code === 'payload_too_large') sendJson(res, 413, fail('payload_too_large', '请求体超过上限'));
        return;
      }
      const auth = verifySignature(req, pathname, raw);
      if (!auth.ok) { sendJson(res, 401, fail(auth.code, '签名校验失败')); return; }
      let parsed;
      try { parsed = JSON.parse(raw.toString('utf8') || '{}'); } catch { sendJson(res, 400, fail('bad_json', '请求体不是合法 JSON')); return; }
      let payload = parsed;
      if (parsed && typeof parsed === 'object' && parsed.sealed) {
        const pt = open(keys.payload, parsed.sealed, AAD_PUBLISH);
        if (!pt) { sendJson(res, 400, fail('bad_seal', '加密信封校验失败')); return; }
        try { payload = JSON.parse(pt.toString('utf8')); } catch { sendJson(res, 400, fail('bad_payload', '信封里的内容不是合法 JSON')); return; }
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) { sendJson(res, 400, fail('bad_payload', '缺少 channel 与 event')); return; }
      const channel = payload.channel;
      const eventName = payload.event;
      if (!validChannel(channel)) { sendJson(res, 400, fail('bad_channel', '频道名不合法')); return; }
      if (typeof eventName !== 'string' || !EVENT_NAME_RE.test(eventName)) { sendJson(res, 400, fail('bad_event', '事件名不合法')); return; }
      const data = payload.data === undefined ? {} : payload.data;
      if (Buffer.byteLength(JSON.stringify(data)) > config.maxPayload) { sendJson(res, 413, fail('payload_too_large', 'data 超过上限')); return; }
      let id = payload.id;
      if (id === undefined || id === null || id === '') id = crypto.randomUUID();
      else if (typeof id !== 'string' || !EVENT_ID_RE.test(id)) { sendJson(res, 400, fail('bad_id', 'id 只能是 8-64 位字母、数字、_ 或 -')); return; }
      if (cluster.seen.has(id)) { sendJson(res, 200, { ok: true, id, duplicate: true, delivered: { local: 0, peers: 0 } }); return; }
      const event = { id, channel, event: eventName, data, ts: Date.now(), node: config.nodeId };
      cluster.markSeen(id);
      const local = hub.publish(event);
      const peers = cluster.publish(event);
      sendJson(res, 200, { ok: true, id, ts: event.ts, node: config.nodeId, delivered: { local, peers } });
      return;
    }

    if (method === 'POST' && pathname === '/api/v1/ticket') {
      let raw;
      try { raw = await readBody(req, 65536); } catch { sendJson(res, 413, fail('payload_too_large', '请求体超过上限')); return; }
      const auth = verifySignature(req, pathname, raw);
      if (!auth.ok) { sendJson(res, 401, fail(auth.code, '签名校验失败')); return; }
      let body;
      try { body = JSON.parse(raw.toString('utf8') || '{}'); } catch { sendJson(res, 400, fail('bad_json', '请求体不是合法 JSON')); return; }
      const sub = body && body.sub;
      if (typeof sub !== 'string' || !SUB_RE.test(sub)) { sendJson(res, 400, fail('bad_sub', 'sub 只能是 1-128 位字母、数字或 _ . : @ -')); return; }
      const ch = body.channels;
      if (!Array.isArray(ch) || ch.length === 0 || ch.length > MAX_CHANNELS_PER_REQUEST || !ch.every(validPattern)) {
        sendJson(res, 400, fail('bad_channels', 'channels 要是 1-64 个合法频道（可用结尾 * 表示前缀）')); return;
      }
      let ttl = Number(body.ttl);
      if (!Number.isFinite(ttl)) ttl = config.ticketTtl;
      ttl = Math.max(10, Math.min(3600, Math.floor(ttl)));
      const now = Math.floor(Date.now() / 1000);
      const claims = { sub, ch, iat: now, exp: now + ttl, n: crypto.randomBytes(9).toString('base64url') };
      const ticket = makeTicket(keys.ticket, claims);
      sendJson(res, 200, { ok: true, ticket, expiresAt: claims.exp, wsUrl: publicWsUrl(req), channels: ch });
      return;
    }

    if (method === 'GET' && pathname === '/api/v1/cluster') {
      const raw = Buffer.alloc(0);
      const auth = verifySignature(req, pathname, raw);
      if (!auth.ok) { sendJson(res, 401, fail(auth.code, '签名校验失败')); return; }
      sendJson(res, 200, { ok: true, ...cluster.status() });
      return;
    }

    sendJson(res, 404, fail('not_found', '没有这个接口'));
  }

  let server;
  if (config.tlsCert && config.tlsKey) {
    server = https.createServer({ cert: fs.readFileSync(config.tlsCert), key: fs.readFileSync(config.tlsKey), minVersion: 'TLSv1.2' }, onRequest);
  } else {
    server = http.createServer(onRequest);
  }

  const clientWss = new WebSocketServer({ noServer: true, maxPayload: 32768, perMessageDeflate: false });
  const clusterWss = new WebSocketServer({ noServer: true, maxPayload: Math.max(262144, config.maxPayload * 4), perMessageDeflate: false });

  server.on('upgrade', (req, socket, head) => {
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { socket.destroy(); return; }
    if (config.allowedHosts.length && !config.allowedHosts.includes(hostnameOf(req))) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'); return;
    }
    if (url.pathname === '/ws') {
      const auth = gateway.authorize(req, url);
      if (!auth.ok) {
        const body = JSON.stringify(fail(auth.code, '票据无效或已过期'));
        socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ' + Buffer.byteLength(body) + '\r\n\r\n' + body); return;
      }
      if (!gateway.originAllowed(req)) {
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'); return;
      }
      clientWss.handleUpgrade(req, socket, head, (ws) => gateway.accept(ws, req, auth.claims));
      return;
    }
    if (url.pathname === '/cluster') {
      clusterWss.handleUpgrade(req, socket, head, (ws) => cluster.accept(ws));
      return;
    }
    socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  });

  let started = false;
  const handle = {
    config, keys, server, hub, gateway, cluster, log,
    listen(port = config.port, host = config.host) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          if (!started) { started = true; cluster.start(); }
          const addr = server.address();
          resolve({ port: typeof addr === 'object' && addr ? addr.port : port, host });
        });
      });
    },
    address() { return server.address(); },
    async close() {
      gateway.closeAll();
      cluster.stop();
      for (const ws of [...clientWss.clients]) { try { ws.terminate(); } catch {} }
      for (const ws of [...clusterWss.clients]) { try { ws.terminate(); } catch {} }
      clientWss.close();
      clusterWss.close();
      await new Promise((resolve) => server.close(() => resolve()));
      server.closeAllConnections?.();
    },
  };
  return handle;
}