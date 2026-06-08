import crypto from 'crypto';
import { config } from '../config.js';

// Server-issued access tokens are HMAC(secret, "v1." + clientId + "." + exp + "." + nonce)
// Stateless verification, expiry-bound, client-bound.
export function issueAccessToken({ clientId, ttlSeconds = 3600 }) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = crypto.randomBytes(8).toString('hex');
  const body = `v1.${clientId}.${exp}.${nonce}`;
  const sig = crypto
    .createHmac('sha256', config.SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifyAccessToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 5 || parts[0] !== 'v1') return null;
  const [version, clientId, expStr, nonce, sig] = parts;
  const body = `${version}.${clientId}.${expStr}.${nonce}`;
  const expected = crypto
    .createHmac('sha256', config.SESSION_SECRET)
    .update(body)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return null;
  return { clientId, exp };
}

export function requireBearer(req, res, next) {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) {
    return res
      .status(401)
      .set('WWW-Authenticate', 'Bearer')
      .json({ error: 'bearer token required' });
  }
  const claims = verifyAccessToken(h.slice('Bearer '.length).trim());
  if (!claims) {
    return res
      .status(401)
      .set('WWW-Authenticate', 'Bearer error="invalid_token"')
      .json({ error: 'invalid token' });
  }
  req.auth = claims;
  next();
}

export function requireAdminKey(req, res, next) {
  const key = req.headers['x-admin-key'];
  if (!key || typeof key !== 'string') {
    return res.status(401).json({ error: 'admin key required' });
  }
  const a = Buffer.from(key);
  const b = Buffer.from(config.ADMIN_KEY);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'invalid admin key' });
  }
  next();
}
