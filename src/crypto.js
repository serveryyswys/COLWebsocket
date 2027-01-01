import crypto from 'node:crypto';

/**
 * 所有密钥都从「共享密钥」用 HKDF-SHA256 派生，PHP 侧用 hash_hkdf() 可算出同一把：
 *   hash_hkdf('sha256', $secret, 32, $info, 'colws/v1')
 * 这样站点设置里只存一个 comm.ws.secret，不必再分发多把密钥。
 */
export const HKDF_SALT = 'colws/v1';
export const TICKET_PREFIX = 'colws-ticket.v1.';
export const AAD_PUBLISH = 'colws/publish/v1';
export const AAD_CLUSTER = 'colws/cluster/v1';

export function hkdf(secret, info, length = 32) {
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(String(secret), 'utf8'), Buffer.from(HKDF_SALT, 'utf8'), Buffer.from(info, 'utf8'), length));
}

export function deriveKeys(appSecret, clusterSecret) {
  return {
    apiMac: hkdf(appSecret, 'api-mac'),
    payload: hkdf(appSecret, 'payload-aes'),
    ticket: hkdf(appSecret, 'ticket-mac'),
    clusterMac: hkdf(clusterSecret || appSecret, 'cluster-mac'),
    clusterEnc: hkdf(clusterSecret || appSecret, 'cluster-aes'),
  };
}

export function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data ?? '').digest('hex');
}

export function hmac(key, text) {
  return crypto.createHmac('sha256', key).update(text).digest();
}

/** 定长比较，避免按字节提前返回带来的时序差 */
export function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ''), 'utf8');
  const y = Buffer.from(String(b ?? ''), 'utf8');
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}

/**
 * AES-256-GCM 封装。返回的四个字段都是 base64url 文本，可以直接放进 JSON。
 * aad 参与认证：把封装挪到别的用途上会解不开。
 */
export function seal(key, plaintext, aad = '') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([cipher.update(Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8')), cipher.final()]);
  return { v: 1, alg: 'aes-256-gcm', iv: b64u(iv), tag: b64u(cipher.getAuthTag()), ct: b64u(ct) };
}

/** 解封；认证失败 / 格式不对一律返回 null，调用方不必区分原因 */
export function open(key, sealed, aad = '') {
  try {
    if (!sealed || typeof sealed !== 'object' || sealed.alg !== 'aes-256-gcm') return null;
    const iv = Buffer.from(String(sealed.iv || ''), 'base64url');
    const tag = Buffer.from(String(sealed.tag || ''), 'base64url');
    const ct = Buffer.from(String(sealed.ct || ''), 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    return null;
  }
}

/** 待签名字符串：METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(body) */
export function requestCanonical(method, path, timestamp, nonce, body) {
  return [String(method).toUpperCase(), path, String(timestamp), String(nonce), sha256Hex(body)].join('\n');
}

export function signRequest(macKey, method, path, timestamp, nonce, body) {
  return b64u(hmac(macKey, requestCanonical(method, path, timestamp, nonce, body)));
}

/**
 * 浏览器连 /ws 用的短期票据：base64url(JSON).base64url(HMAC-SHA256)。
 * claims: { sub, ch: [频道或结尾带 * 的前缀], iat, exp, n }
 */
export function makeTicket(ticketKey, claims) {
  const payload = b64u(Buffer.from(JSON.stringify(claims), 'utf8'));
  const sig = b64u(hmac(ticketKey, TICKET_PREFIX + payload));
  return payload + '.' + sig;
}

export function verifyTicket(ticketKey, ticket, nowSec) {
  if (typeof ticket !== 'string' || ticket.length < 16 || ticket.length > 8192) return { ok: false, code: 'bad_ticket' };
  const parts = ticket.split('.');
  if (parts.length !== 2) return { ok: false, code: 'bad_ticket' };
  const [payload, sig] = parts;
  const expect = b64u(hmac(ticketKey, TICKET_PREFIX + payload));
  if (!safeEqual(sig, expect)) return { ok: false, code: 'bad_ticket' };
  let claims;
  try { claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); } catch { return { ok: false, code: 'bad_ticket' }; }
  if (!claims || typeof claims !== 'object') return { ok: false, code: 'bad_ticket' };
  const now = Math.floor(nowSec ?? Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp <= now) return { ok: false, code: 'ticket_expired' };
  if (typeof claims.iat === 'number' && claims.iat > now + 60) return { ok: false, code: 'bad_ticket' };
  if (typeof claims.sub !== 'string' || claims.sub === '') return { ok: false, code: 'bad_ticket' };
  if (!Array.isArray(claims.ch) || claims.ch.length === 0) return { ok: false, code: 'bad_ticket' };
  return { ok: true, claims };
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}
