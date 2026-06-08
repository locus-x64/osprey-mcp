import crypto from 'crypto';
import { config } from '../config.js';

const TTL_MS = 60_000;
const used = new Map(); // nonce -> exp

setInterval(() => {
  const now = Date.now();
  for (const [nonce, exp] of used) {
    if (exp <= now) used.delete(nonce);
  }
}, 30_000).unref();

function hmac(payload) {
  return crypto
    .createHmac('sha256', config.BRIDGE_CODE_KEY)
    .update(payload)
    .digest('base64url');
}

export function issueCode({ clientId, upstreamTokens, mcpCodeChallenge }) {
  const body = {
    cid: clientId,
    tok: upstreamTokens,
    cc: mcpCodeChallenge,
    exp: Date.now() + TTL_MS,
    nonce: crypto.randomBytes(16).toString('hex'),
  };
  const payload = Buffer.from(JSON.stringify(body)).toString('base64url');
  const sig = hmac(payload);
  return `${payload}.${sig}`;
}

export function verifyCode(code, expectedClientId) {
  if (!code || typeof code !== 'string' || !code.includes('.')) return null;
  const [payload, sig] = code.split('.');
  if (!sig) return null;
  const expected = hmac(payload);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let body;
  try {
    body = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!body || typeof body !== 'object') return null;
  if (body.cid !== expectedClientId) return null;
  if (typeof body.exp !== 'number' || body.exp < Date.now()) return null;
  if (used.has(body.nonce)) return null;
  used.set(body.nonce, body.exp);
  return body;
}
