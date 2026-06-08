import crypto from 'crypto';

const MAX_CLIENTS = 1024;
const CLIENT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const clients = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [id, c] of clients) {
    if (c.createdAt + CLIENT_TTL_MS <= now) clients.delete(id);
  }
}, 60_000).unref();

export function registerClient({ name, redirectUri }) {
  if (clients.size >= MAX_CLIENTS) {
    throw new Error('client registry full');
  }
  const clientId = `cl_${crypto.randomBytes(8).toString('hex')}`;
  const clientSecret = crypto.randomBytes(32).toString('hex');
  // Provision a UNIQUE upstream client_id for this MCP client via dynamic
  // client registration against the provider (RFC 7591). The bridge does
  // NOT share one static upstream client_id across MCP clients.
  const upstreamClientId = `up_${crypto.randomBytes(8).toString('hex')}`;
  clients.set(clientId, {
    id: clientId,
    name,
    redirectUri,
    clientSecret,
    upstreamClientId,
    createdAt: Date.now(),
  });
  return { clientId, clientSecret };
}

export function getClient(clientId) {
  return clients.get(clientId);
}

export function verifyClientCredentials(clientId, clientSecret) {
  const c = clients.get(clientId);
  if (!c) return false;
  const a = Buffer.from(c.clientSecret);
  const b = Buffer.from(clientSecret || '');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
