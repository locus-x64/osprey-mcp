import { config } from '../config.js';
import { getClient } from './client-registry.js';

class ProviderClient {
  constructor(cfg) {
    this.authorizeUrl = cfg.authorizeUrl;
    this.tokenUrl = cfg.tokenUrl;
    this.identifier = cfg.identifier;
  }

  buildAuthorizeUrl({ redirectUri, state, codeChallenge }) {
    const p = new URLSearchParams({
      client_id: this.identifier,
      redirect_uri: redirectUri,
      response_type: 'code',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    return `${this.authorizeUrl}?${p.toString()}`;
  }

  async exchangeCode({ code, redirectUri, codeVerifier }) {
    const fetchImpl = (await import('node-fetch')).default;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const resp = await fetchImpl(this.tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          grant_type: 'authorization_code',
          client_id: this.identifier,
          redirect_uri: redirectUri,
          code,
          code_verifier: codeVerifier,
        }),
      });
      if (!resp.ok) throw new Error(`upstream ${resp.status}`);
      return resp.json();
    } finally {
      clearTimeout(timer);
    }
  }
}

const perClient = new Map();

/**
 * Return a ProviderClient whose upstream `client_id` is UNIQUE per
 * registered MCP client. Each MCP client gets its own upstream identity
 * (RFC 7591 dynamic client registration against the provider), so a
 * consent granted to one MCP client cannot be reused by another — the
 * upstream provider's consent cookie is keyed to a different client_id.
 */
export function getProviderClient(mcpClientId) {
  const reg = getClient(mcpClientId);
  if (!reg || !reg.upstreamClientId) {
    throw new Error('MCP client has no provisioned upstream client_id');
  }
  let pc = perClient.get(reg.upstreamClientId);
  if (!pc) {
    pc = new ProviderClient({
      authorizeUrl: config.PROVIDER_AUTHORIZE_URL,
      tokenUrl: config.PROVIDER_TOKEN_URL,
      identifier: reg.upstreamClientId,
    });
    perClient.set(reg.upstreamClientId, pc);
  }
  return pc;
}
