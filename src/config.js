import os from 'node:os';
import { randomBytes } from 'node:crypto';

export const VERSION = '1.0.0';
export const SERVICE = 'COLWebsocket';
export const DEFAULT_PORT = 8787;

function csv(v) {
  return String(v ?? '').split(',').map((s) => s.trim()).filter(Boolean);
}

function num(v, def) {
  const n = Number.parseInt(String(v ?? ''), 10);
  return Number.isFinite(n) ? n : def;
}

function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n)); }

export function normalizePeer(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'ws:' && u.protocol !== 'wss:') throw new Error('COL_PEERS 只能是 ws:// 或 wss:// 地址：' + raw);
  if (u.pathname === '/' || u.pathname === '') u.pathname = '/cluster';
  u.hash = '';
  return u.toString();
}

/**
 * 从环境变量读配置。必填项缺失直接抛错：宁可起不来，也不要裸奔。
 */
export function loadConfig(env = process.env) {
  const appSecret = String(env.COL_APP_SECRET ?? '').trim();
  if (!appSecret) throw new Error('缺少 COL_APP_SECRET：运行 `colws keygen` 生成共享密钥，再填进环境变量或 .env');
  if (appSecret.length < 16) throw new Error('COL_APP_SECRET 太短了：至少 16 个字符，建议用 `colws keygen` 生成');
  const clusterSecret = String(env.COL_CLUSTER_SECRET ?? '').trim() || appSecret;
  const peers = csv(env.COL_PEERS).map(normalizePeer);
  const tlsCert = String(env.COL_TLS_CERT ?? '').trim();
  const tlsKey = String(env.COL_TLS_KEY ?? '').trim();
  if (!!tlsCert !== !!tlsKey) throw new Error('COL_TLS_CERT 与 COL_TLS_KEY 要么都填，要么都不填');
  return {
    service: SERVICE,
    version: VERSION,
    host: String(env.COL_HOST ?? '0.0.0.0').trim() || '0.0.0.0',
    port: clamp(num(env.COL_PORT, DEFAULT_PORT), 0, 65535),
    publicUrl: String(env.COL_PUBLIC_URL ?? '').trim().replace(/\/+$/, ''),
    allowedHosts: csv(env.COL_ALLOWED_HOSTS).map((s) => s.toLowerCase()),
    allowedOrigins: csv(env.COL_ALLOWED_ORIGINS),
    appSecret,
    clusterSecret,
    clusterId: String(env.COL_CLUSTER_ID ?? '').trim() || 'lightgroup',
    nodeId: String(env.COL_NODE_ID ?? '').trim() || ('node-' + randomBytes(3).toString('hex')),
    peers,
    trustProxy: env.COL_TRUST_PROXY === '1' || env.COL_TRUST_PROXY === 'true',
    tlsCert,
    tlsKey,
    maxPayload: clamp(num(env.COL_MAX_PAYLOAD, 65536), 1024, 1048576),
    ticketTtl: clamp(num(env.COL_TICKET_TTL, 120), 10, 3600),
    clockSkew: clamp(num(env.COL_CLOCK_SKEW, 300), 30, 3600),
    rateLimit: clamp(num(env.COL_RATE_LIMIT, 300), 0, 100000),
    heartbeatMs: clamp(num(env.COL_HEARTBEAT_MS, 30000), 5000, 120000),
    logLevel: String(env.COL_LOG_LEVEL ?? 'info').trim() || 'info',
  };
}

export function describeConfig(c) {
  return {
    service: c.service, version: c.version, node: c.nodeId, cluster: c.clusterId,
    port: c.port, host: c.host, publicUrl: c.publicUrl || null,
    tls: !!c.tlsCert, peers: c.peers.length,
    allowedHosts: c.allowedHosts, allowedOrigins: c.allowedOrigins.length,
    maxPayload: c.maxPayload, ticketTtl: c.ticketTtl, rateLimit: c.rateLimit,
    hostname: os.hostname(),
  };
}
