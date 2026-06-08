import crypto from 'crypto';

const REDACT_KEYS = new Set([
  'password',
  'token',
  'secret',
  'access_token',
  'refresh_token',
  'authorization',
  'client_secret',
  'code',
  'code_verifier',
  'session',
]);

function scrub(value) {
  if (value == null) return value;
  if (Array.isArray(value)) return value.map(scrub);
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (REDACT_KEYS.has(k.toLowerCase())) {
        out[k] = '<redacted>';
      } else {
        out[k] = scrub(v);
      }
    }
    return out;
  }
  return value;
}

export function newCorrelationId() {
  return crypto.randomBytes(8).toString('hex');
}

export function audit(event, data = {}) {
  const entry = {
    ts: new Date().toISOString(),
    event,
    ...scrub(data),
  };
  process.stdout.write(JSON.stringify(entry) + '\n');
}

export function correlationMiddleware(req, _res, next) {
  req.cid = req.headers['x-correlation-id'] || newCorrelationId();
  next();
}
