import test from 'node:test';
import assert from 'node:assert/strict';
import { hkdf, deriveKeys, seal, open, makeTicket, verifyTicket, signRequest, requestCanonical, sha256Hex, randomToken, AAD_PUBLISH, AAD_CLUSTER, TICKET_PREFIX, b64u, hmac } from '../src/crypto.js';

const APP = 'test-app-secret-0123456789abcdef';
const CLU = 'test-cluster-secret-0123456789abcdef';

test('hkdf derives 32-byte keys per info, deterministic', () => {
  const a = hkdf(APP, 'api-mac');
  assert.equal(a.length, 32);
  assert.deepEqual(a, hkdf(APP, 'api-mac'));
  assert.notDeepEqual(a, hkdf(APP, 'payload-aes'));
  assert.notDeepEqual(a, hkdf('other-secret-0123456789', 'api-mac'));
});

test('deriveKeys wires app and cluster secrets separately', () => {
  const k = deriveKeys(APP, CLU);
  assert.deepEqual(k.apiMac, hkdf(APP, 'api-mac'));
  assert.deepEqual(k.payload, hkdf(APP, 'payload-aes'));
  assert.deepEqual(k.ticket, hkdf(APP, 'ticket-mac'));
  assert.deepEqual(k.clusterMac, hkdf(CLU, 'cluster-mac'));
  assert.deepEqual(k.clusterEnc, hkdf(CLU, 'cluster-aes'));
  const fallback = deriveKeys(APP, '');
  assert.deepEqual(fallback.clusterMac, hkdf(APP, 'cluster-mac'));
});

test('seal/open roundtrip, tamper detection and AAD binding', () => {
  const key = hkdf(APP, 'payload-aes');
  const sealed = seal(key, JSON.stringify({ a: 1, text: '你好' }), AAD_PUBLISH);
  assert.equal(sealed.v, 1); assert.equal(sealed.alg, 'aes-256-gcm');
  assert.equal(sealed.iv.length, 16); assert.equal(sealed.tag.length, 22);
  assert.deepEqual(JSON.parse(open(key, sealed, AAD_PUBLISH).toString()), { a: 1, text: '你好' });
  assert.equal(open(key, sealed, AAD_CLUSTER), null);
  const tampered = { ...sealed, ct: b64u(Buffer.concat([Buffer.from(sealed.ct, 'base64url'), Buffer.from([0])])) };
  assert.equal(open(key, tampered, AAD_PUBLISH), null);
  assert.equal(open(hkdf('wrong-secret-0123456789', 'payload-aes'), sealed, AAD_PUBLISH), null);
  assert.equal(open(key, { ...sealed, iv: sealed.iv }, ''), null);
  // 每次 IV 不同
  assert.notEqual(seal(key, 'x', '').iv, seal(key, 'x', '').iv);
});

test('request canonical and signature', () => {
  const body = '{"channel":"a"}';
  const c = requestCanonical('post', '/api/v1/publish', 1700000000, 'abc12345', body);
  assert.equal(c, 'POST\n/api/v1/publish\n1700000000\nabc12345\n' + sha256Hex(body));
  const sig = signRequest(hkdf(APP, 'api-mac'), 'POST', '/api/v1/publish', 1700000000, 'abc12345', body);
  assert.equal(typeof sig, 'string');
  assert.notEqual(sig, signRequest(hkdf(APP, 'api-mac'), 'POST', '/api/v1/publish', 1700000001, 'abc12345', body));
  assert.notEqual(sig, signRequest(hkdf(APP, 'api-mac'), 'POST', '/api/v1/publish', 1700000000, 'abc12345', body + ' '));
});

test('ticket: valid, expired, tampered, wrong key', () => {
  const key = hkdf(APP, 'ticket-mac');
  const now = 1700000000;
  const claims = { sub: 'u_1', ch: ['chat.1', 'user.*'], iat: now, exp: now + 120, n: 'nonce123' };
  const ticket = makeTicket(key, claims);
  assert.equal(ticket.split('.').length, 2);
  assert.deepEqual(verifyTicket(key, ticket, now + 1), { ok: true, claims });
  assert.deepEqual(verifyTicket(key, ticket, now + 121), { ok: false, code: 'ticket_expired' });
  const [p, s] = ticket.split('.');
  assert.equal(verifyTicket(key, p + '.x' + s, now).ok, false);
  assert.equal(verifyTicket(hkdf('other-secret-0123456789', 'ticket-mac'), ticket, now).ok, false);
  assert.equal(verifyTicket(key, 'garbage', now).ok, false);
  assert.equal(verifyTicket(key, '', now).ok, false);
  // 签名覆盖 TICKET_PREFIX
  const fake = b64u(Buffer.from(JSON.stringify({ sub: 'admin', ch: ['*'], exp: now + 999 })));
  const forged = fake + '.' + b64u(hmac(key, fake));
  assert.equal(verifyTicket(key, forged, now).ok, false);
  assert.equal(TICKET_PREFIX, 'colws-ticket.v1.');
});

test('randomToken is url-safe and sized', () => {
  const t = randomToken(32);
  assert.match(t, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(t, randomToken(32));
});
