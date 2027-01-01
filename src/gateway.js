import crypto from 'node:crypto';
import { verifyTicket } from './crypto.js';
import { channelAllowed, validChannel } from './hub.js';

const MAX_SUBS_PER_MESSAGE = 64;
const MAX_CHANNELS_PER_TICKET = 256;
const MAX_CLIENTS = 5000;
const MAX_CLIENTS_PER_SUB = 8;
const INBOUND_WINDOW_MS = 10000;
const INBOUND_MAX = 120;

function bearer(req) {
  const h = String(req.headers.authorization || '');
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
}

/**
 * 浏览器 / 应用端的 WebSocket 网关：/ws?ticket=<票据>
 * 票据由站点后端用 comm.ws.secret 签发，短期有效；连上以后只能订阅票据许可的频道。
 */
export class Gateway {
  constructor({ config, keys, hub, log }) {
    this.config = config;
    this.keys = keys;
    this.hub = hub;
    this.log = log;
    this.bySub = new Map();
    this.heartbeat = setInterval(() => this.sweep(), config.heartbeatMs);
    this.heartbeat.unref?.();
  }

  /** 在 HTTP Upgrade 之前校验票据；失败时返回原因，调用方回 401 */
  authorize(req, url) {
    const ticket = url.searchParams.get('ticket') || bearer(req);
    const v = verifyTicket(this.keys.ticket, ticket, Math.floor(Date.now() / 1000));
    if (!v.ok) return v;
    const ch = v.claims.ch;
    if (!Array.isArray(ch) || ch.length === 0 || ch.length > MAX_CHANNELS_PER_TICKET) return { ok: false, code: 'bad_ticket' };
    if (!ch.every((c) => typeof c === 'string' && (validChannel(c) || (c.endsWith('*') && validChannel(c.slice(0, -1) + 'x'))))) return { ok: false, code: 'bad_ticket' };
    return v;
  }

  /** 校验 Origin（配置了白名单才校验） */
  originAllowed(req) {
    const list = this.config.allowedOrigins;
    if (!list || list.length === 0) return true;
    const origin = String(req.headers.origin || '');
    return list.includes(origin);
  }

  accept(ws, req, claims) {
    if (this.hub.size >= MAX_CLIENTS) { ws.close(4429, 'server_busy'); return; }
    const subCount = this.bySub.get(claims.sub) || 0;
    if (subCount >= MAX_CLIENTS_PER_SUB) { ws.close(4429, 'too_many_connections'); return; }
    this.bySub.set(claims.sub, subCount + 1);

    const client = {
      id: crypto.randomUUID(),
      ws,
      sub: claims.sub,
      allowed: claims.ch.slice(),
      subs: new Set(),
      alive: true,
      windowStart: Date.now(),
      windowCount: 0,
      send: (s) => { if (ws.readyState === 1) ws.send(s); },
    };
    this.hub.add(client);

    const send = (o) => client.send(JSON.stringify(o));
    send({
      op: 'welcome', v: 1, service: 'COLWebsocket', node: this.config.nodeId, sub: claims.sub,
      channels: client.allowed, ts: Date.now(), heartbeatMs: this.config.heartbeatMs, maxPayload: this.config.maxPayload,
    });

    ws.on('pong', () => { client.alive = true; });
    ws.on('message', (data, isBinary) => {
      if (isBinary) { send({ op: 'error', code: 'bad_message', message: '只接受 JSON 文本帧' }); return; }
      client.alive = true;
      const now = Date.now();
      if (now - client.windowStart > INBOUND_WINDOW_MS) { client.windowStart = now; client.windowCount = 0; }
      client.windowCount++;
      if (client.windowCount > INBOUND_MAX) { send({ op: 'error', code: 'rate_limited' }); ws.close(4429, 'rate_limited'); return; }
      let msg;
      try { msg = JSON.parse(String(data)); } catch { send({ op: 'error', code: 'bad_json' }); return; }
      if (!msg || typeof msg !== 'object' || Array.isArray(msg)) { send({ op: 'error', code: 'bad_message' }); return; }
      this.onMessage(client, msg, send);
    });
    ws.on('close', () => {
      this.hub.remove(client.id);
      const n = (this.bySub.get(claims.sub) || 1) - 1;
      if (n <= 0) this.bySub.delete(claims.sub); else this.bySub.set(claims.sub, n);
    });
    ws.on('error', () => {});
  }

  onMessage(client, msg, send) {
    switch (msg.op) {
      case 'ping':
        send({ op: 'pong', t: msg.t ?? null, ts: Date.now() });
        return;
      case 'subscribe': {
        const list = Array.isArray(msg.channels) ? msg.channels : [];
        if (list.length === 0 || list.length > MAX_SUBS_PER_MESSAGE) { send({ op: 'error', code: 'bad_channels' }); return; }
        const ok = [];
        const forbidden = [];
        const invalid = [];
        for (const ch of list) {
          if (typeof ch !== 'string' || !validChannel(ch)) { invalid.push(String(ch)); continue; }
          if (!channelAllowed(client.allowed, ch)) { forbidden.push(ch); continue; }
          this.hub.subscribe(client, ch);
          ok.push(ch);
        }
        send({ op: 'subscribed', channels: ok, ...(forbidden.length ? { forbidden } : {}), ...(invalid.length ? { invalid } : {}) });
        return;
      }
      case 'unsubscribe': {
        const list = Array.isArray(msg.channels) ? msg.channels : [];
        const ok = [];
        for (const ch of list) { if (typeof ch === 'string' && client.subs.has(ch)) { this.hub.unsubscribe(client, ch); ok.push(ch); } }
        send({ op: 'unsubscribed', channels: ok });
        return;
      }
      default:
        send({ op: 'error', code: 'bad_op' });
    }
  }

  sweep() {
    for (const client of this.hub.clients.values()) {
      if (!client.alive) { try { client.ws.terminate(); } catch {} continue; }
      client.alive = false;
      try { client.ws.ping(); } catch {}
    }
  }

  closeAll() {
    clearInterval(this.heartbeat);
    for (const client of [...this.hub.clients.values()]) { try { client.ws.close(1001, 'server_shutdown'); } catch {} }
  }
}
