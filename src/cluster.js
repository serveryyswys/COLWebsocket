import crypto from 'node:crypto';
import { WebSocket } from 'ws';
import { seal, open, hmac, b64u, safeEqual, AAD_CLUSTER } from './crypto.js';
import { validChannel } from './hub.js';

const HANDSHAKE_WINDOW_S = 60;
const MAX_HOPS = 8;
const SEEN_TTL_MS = 120000;
const SEEN_MAX = 10000;

/**
 * 通过 WSS 互联的集群。
 * - 每个节点主动拨 COL_PEERS 里的地址（ws/wss，默认路径 /cluster）；
 * - 握手用 cluster-mac 做 HMAC 双向认证，之后每一帧都用 cluster-aes 做 AES-256-GCM 加解密；
 * - 节点间不做持久化队列：对端离线时这一份不投递，在线节点仍会收到；
 * - 事件按 id 去重，转发时排除来路，环路不会无限打转。
 */
export class Cluster {
  constructor({ config, keys, hub, log }) {
    this.config = config;
    this.keys = keys;
    this.hub = hub;
    this.log = log;
    this.links = new Map();
    this.seq = 0;
    this.seen = new Map();
    this.backoff = new Map();
    this.retryTimers = new Set();
    this.timer = null;
    this.stopped = false;
  }

  get enabled() { return this.config.peers.length > 0; }

  start() {
    if (!this.enabled) return;
    this.stopped = false;
    for (const url of this.config.peers) this.dial(url);
    this.timer = setInterval(() => this.tick(), Math.min(this.config.heartbeatMs, 15000));
    this.timer.unref?.();
  }

  stop() {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    for (const t of this.retryTimers) clearTimeout(t);
    this.retryTimers.clear();
    for (const link of [...this.links.values()]) {
      clearTimeout(link.helloTimer);
      try { link.ws.terminate(); } catch {}
    }
    this.links.clear();
  }

  signHello(kind, ts, nonce, peerNonce, node = this.config.nodeId) {
    const parts = [kind, this.config.clusterId, node, String(ts), String(nonce)];
    if (peerNonce) parts.push(String(peerNonce));
    return b64u(hmac(this.keys.clusterMac, parts.join('\n')));
  }

  verifyHello(kind, msg, peerNonce) {
    if (!msg || msg.v !== 1 || msg.cluster !== this.config.clusterId) return false;
    if (typeof msg.node !== 'string' || msg.node.length < 1 || msg.node.length > 64) return false;
    if (typeof msg.ts !== 'number' || Math.abs(Date.now() / 1000 - msg.ts) > HANDSHAKE_WINDOW_S) return false;
    if (typeof msg.nonce !== 'string' || msg.nonce.length < 8 || msg.nonce.length > 64) return false;
    // 签名里的 node 是发件人自己：验证时必须用 msg.node 而不是本节点的 nodeId
    const expect = this.signHello(kind, msg.ts, msg.nonce, peerNonce, msg.node);
    return typeof msg.sig === 'string' && safeEqual(msg.sig, expect);
  }

  dial(url) {
    if (this.stopped) return;
    let ws;
    try {
      ws = new WebSocket(url, { handshakeTimeout: 10000, perMessageDeflate: false, maxPayload: Math.max(262144, this.config.maxPayload * 4) });
    } catch (e) {
      this.log.warn('cluster dial failed', { url, err: e.message });
      this.scheduleRetry(url);
      return;
    }
    const link = { id: ++this.seq, url, direction: 'out', ws, state: 'connecting', node: null, since: Date.now(), lastSeen: Date.now(), nonce: null, helloTimer: null, noRetry: false };
    this.links.set(link.id, link);
    link.helloTimer = setTimeout(() => { if (link.state !== 'ready') { try { ws.terminate(); } catch {} } }, 10000);
    ws.on('open', () => {
      const ts = Math.floor(Date.now() / 1000);
      link.nonce = crypto.randomBytes(12).toString('base64url');
      ws.send(JSON.stringify({ op: 'hello', v: 1, cluster: this.config.clusterId, node: this.config.nodeId, ts, nonce: link.nonce, sig: this.signHello('hello', ts, link.nonce) }));
    });
    ws.on('message', (data, isBinary) => this.onMessage(link, data, isBinary));
    ws.on('error', (e) => { this.log.debug('cluster link error', { url, err: e.message }); });
    ws.on('close', () => {
      const wasReady = link.state === 'ready';
      this.dropLink(link);
      if (wasReady) this.log.info('cluster peer disconnected', { url, node: link.node });
      if (!link.noRetry) this.scheduleRetry(url);
    });
  }

  /** 接受别的节点连进来的 /cluster 连接 */
  accept(ws) {
    const link = { id: ++this.seq, url: null, direction: 'in', ws, state: 'connecting', node: null, since: Date.now(), lastSeen: Date.now(), nonce: null, helloTimer: null, noRetry: true };
    this.links.set(link.id, link);
    link.helloTimer = setTimeout(() => { if (link.state !== 'ready') { try { ws.terminate(); } catch {} } }, 10000);
    ws.on('message', (data, isBinary) => this.onMessage(link, data, isBinary));
    ws.on('close', () => {
      const wasReady = link.state === 'ready';
      this.dropLink(link);
      if (wasReady) this.log.info('cluster peer disconnected', { node: link.node });
    });
    ws.on('error', () => {});
  }

  dropLink(link) {
    clearTimeout(link.helloTimer);
    this.links.delete(link.id);
  }

  scheduleRetry(url) {
    if (this.stopped) return;
    const delay = this.backoff.get(url) ?? 1000;
    this.backoff.set(url, Math.min(delay * 2, 30000));
    const t = setTimeout(() => { this.retryTimers.delete(t); this.dial(url); }, delay);
    t.unref?.();
    this.retryTimers.add(t);
  }

  markReady(link, node) {
    clearTimeout(link.helloTimer);
    link.state = 'ready';
    link.node = node;
    link.since = Date.now();
    link.lastSeen = Date.now();
    if (link.url) this.backoff.delete(link.url);
    this.log.info('cluster peer connected', { node, url: link.url, direction: link.direction });
  }

  onMessage(link, data, isBinary) {
    if (isBinary) { try { link.ws.close(4400, 'binary_not_supported'); } catch {} return; }
    let msg;
    try { msg = JSON.parse(String(data)); } catch { try { link.ws.close(4400, 'bad_json'); } catch {} return; }
    if (!msg || typeof msg !== 'object') { try { link.ws.close(4400, 'bad_message'); } catch {} return; }
    link.lastSeen = Date.now();

    if (link.state === 'connecting') {
      if (link.direction === 'in') {
        if (msg.op !== 'hello' || !this.verifyHello('hello', msg, null)) { try { link.ws.close(4401, 'unauthorized'); } catch {} return; }
        if (msg.node === this.config.nodeId) { try { link.ws.close(4409, 'self'); } catch {} return; }
        const ts = Math.floor(Date.now() / 1000);
        const nonce = crypto.randomBytes(12).toString('base64url');
        link.ws.send(JSON.stringify({ op: 'welcome', v: 1, cluster: this.config.clusterId, node: this.config.nodeId, ts, nonce, peerNonce: msg.nonce, sig: this.signHello('welcome', ts, nonce, msg.nonce) }));
        this.markReady(link, msg.node);
      } else {
        if (msg.op !== 'welcome' || msg.peerNonce !== link.nonce || !this.verifyHello('welcome', msg, link.nonce)) {
          link.noRetry = true;
          try { link.ws.close(4401, 'unauthorized'); } catch {}
          return;
        }
        if (msg.node === this.config.nodeId) { link.noRetry = true; try { link.ws.close(4409, 'self'); } catch {} return; }
        this.markReady(link, msg.node);
      }
      return;
    }

    // 已认证的链路：之后只接受加密帧
    if (msg.op !== 'seal' || !msg.sealed) { try { link.ws.close(4402, 'expected_sealed'); } catch {} return; }
    const pt = open(this.keys.clusterEnc, msg.sealed, AAD_CLUSTER);
    if (!pt) { this.log.warn('cluster frame failed authentication', { node: link.node }); try { link.ws.close(4403, 'bad_seal'); } catch {} return; }
    let inner;
    try { inner = JSON.parse(pt.toString('utf8')); } catch { return; }
    if (!inner || typeof inner !== 'object') return;
    if (inner.op === 'ping') { this.sendSealed(link, { op: 'pong', ts: inner.ts ?? null }); return; }
    if (inner.op === 'pong') return;
    if (inner.op !== 'event') return;
    this.relay(link, inner);
  }

  relay(link, ev) {
    if (typeof ev.id !== 'string' || ev.id.length < 4 || ev.id.length > 64) return;
    if (!validChannel(ev.channel) || typeof ev.event !== 'string' || ev.event.length === 0) return;
    const hops = Number.isFinite(ev.hops) ? ev.hops : 0;
    if (hops > MAX_HOPS) return;
    if (this.seen.has(ev.id)) return;
    this.markSeen(ev.id);
    this.hub.publish({ id: ev.id, channel: ev.channel, event: ev.event, data: ev.data, ts: ev.ts || Date.now(), node: ev.node || link.node });
    for (const other of this.links.values()) {
      if (other.id === link.id || other.state !== 'ready') continue;
      this.sendSealed(other, { ...ev, hops: hops + 1 });
    }
  }

  markSeen(id) {
    if (this.seen.size > SEEN_MAX) {
      const now = Date.now();
      for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k);
      if (this.seen.size > SEEN_MAX) this.seen.clear();
    }
    this.seen.set(id, Date.now() + SEEN_TTL_MS);
  }

  sendSealed(link, obj) {
    if (!link.ws || link.ws.readyState !== 1) return false;
    const sealed = seal(this.keys.clusterEnc, JSON.stringify(obj), AAD_CLUSTER);
    try { link.ws.send(JSON.stringify({ op: 'seal', sealed })); return true; } catch { return false; }
  }

  /** 本节点发布后，把事件推给所有已就绪的对端，返回推了几条链路 */
  publish(event) {
    let sent = 0;
    for (const link of this.links.values()) {
      if (link.state !== 'ready') continue;
      if (this.sendSealed(link, { op: 'event', ...event, hops: 0 })) sent++;
    }
    return sent;
  }

  tick() {
    const now = Date.now();
    for (const link of [...this.links.values()]) {
      if (link.state === 'connecting') { if (now - link.since > 15000) { try { link.ws.terminate(); } catch {} } continue; }
      if (now - link.lastSeen > Math.max(90000, this.config.heartbeatMs * 3)) { try { link.ws.terminate(); } catch {} continue; }
      this.sendSealed(link, { op: 'ping', ts: now });
    }
    for (const [id, exp] of this.seen) if (exp <= now) this.seen.delete(id);
  }

  status() {
    const nodes = [];
    for (const link of this.links.values()) {
      if (link.state !== 'ready') continue;
      nodes.push({ node: link.node, url: link.url || null, direction: link.direction, since: link.since, lastSeen: link.lastSeen });
    }
    return { id: this.config.clusterId, node: this.config.nodeId, peers: this.config.peers, nodes, seen: this.seen.size };
  }
}