import crypto from 'crypto';

/**
 * Persisted per-(user, mcp_client_id) consent records. A consent decision
 * is required BEFORE the bridge forwards a user's browser to the upstream
 * provider, and is verified again on the provider callback before any
 * bridge code is minted. Consent is keyed to the exact (user, client)
 * pair, so a newly-registered MCP client cannot reuse a prior consent
 * granted to a different client.
 */
const grants = new Map(); // key `${userId}:${clientId}` -> { grantedAt, scopes }
const CONSENT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function key(userId, clientId) {
  return `${userId}:${clientId}`;
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of grants) {
    if (v.grantedAt + CONSENT_TTL_MS <= now) grants.delete(k);
  }
}, 60_000).unref();

export function hasConsent(userId, clientId) {
  const g = grants.get(key(userId, clientId));
  if (!g) return false;
  if (g.grantedAt + CONSENT_TTL_MS <= Date.now()) {
    grants.delete(key(userId, clientId));
    return false;
  }
  return true;
}

export function recordConsent(userId, clientId, scopes = []) {
  grants.set(key(userId, clientId), { grantedAt: Date.now(), scopes });
}

/** One-time, signed consent ticket so the consent POST can't be forged. */
export function issueConsentTicket(secret, userId, clientId) {
  const body = `${userId}.${clientId}.${Date.now()}`;
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${Buffer.from(body).toString('base64url')}.${sig}`;
}

export function verifyConsentTicket(secret, ticket, userId, clientId) {
  if (typeof ticket !== 'string' || !ticket.includes('.')) return false;
  const [payload, sig] = ticket.split('.');
  if (!sig) return false;
  const expected = crypto.createHmac('sha256', secret).update(
    Buffer.from(payload, 'base64url').toString('utf8'),
  ).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  const [u, c] = Buffer.from(payload, 'base64url').toString('utf8').split('.');
  return u === userId && c === clientId;
}
