import crypto from 'crypto';
import { config } from '../config.js';
import { getProviderClient } from './provider-client.js';
import {
  registerClient,
  getClient,
  verifyClientCredentials,
} from './client-registry.js';
import { issueCode, verifyCode } from './bridge-codes.js';
import { issueAccessToken } from '../middleware/bearer-auth.js';
import {
  hasConsent,
  recordConsent,
  issueConsentTicket,
  verifyConsentTicket,
} from './consent-store.js';
import { audit } from '../observability/audit.js';

function pkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto
    .createHash('sha256')
    .update(verifier)
    .digest('base64url');
  return { verifier, challenge };
}

function randomState() {
  return crypto.randomBytes(16).toString('hex');
}

function isValidRedirectUri(value) {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const u = new URL(value);
    if (u.protocol === 'https:') return true;
    if (
      u.protocol === 'http:' &&
      (u.hostname === 'localhost' || u.hostname === '127.0.0.1')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function isValidName(value) {
  return (
    typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= 128 &&
    /^[\w .\-]+$/.test(value)
  );
}

const PKCE_RE = /^[A-Za-z0-9_\-]{43,128}$/;

function isValidPkceChallenge(value) {
  return typeof value === 'string' && PKCE_RE.test(value);
}

function callbackUrl() {
  return `${config.PUBLIC_BASE_URL}/auth/provider-callback`;
}

function verifyMcpPkce(verifier, challenge) {
  if (typeof verifier !== 'string' || verifier.length < 43 || verifier.length > 128) {
    return false;
  }
  const computed = crypto
    .createHash('sha256')
    .update(verifier)
    .digest('base64url');
  const a = Buffer.from(computed);
  const b = Buffer.from(challenge);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

export function mountAuth(app, requireAdminKey) {
  // Establish the user identity that consent is keyed to. A real bridge
  // authenticates the user (SSO, password, etc.) here; the demo trusts a
  // signed session set by this endpoint. Consent is per (user, client).
  app.post('/auth/login', (req, res) => {
    const { user_id } = req.body || {};
    if (typeof user_id !== 'string' || !/^[\w.\-]{1,64}$/.test(user_id)) {
      return res.status(400).json({ error: 'invalid user_id' });
    }
    req.session.userId = user_id;
    res.json({ ok: true });
  });

  app.post('/auth/clients', requireAdminKey, (req, res) => {
    const { name, redirect_uri } = req.body || {};
    if (!isValidName(name)) {
      return res.status(400).json({ error: 'invalid name' });
    }
    if (!isValidRedirectUri(redirect_uri)) {
      return res.status(400).json({ error: 'invalid redirect_uri' });
    }
    let result;
    try {
      result = registerClient({ name, redirectUri: redirect_uri });
    } catch (e) {
      return res.status(503).json({ error: e.message });
    }
    audit('auth.client.registered', {
      cid: req.cid,
      client_id: result.clientId,
      name,
    });
    res.json({ client_id: result.clientId, client_secret: result.clientSecret });
  });

  app.get('/auth/authorize', (req, res) => {
    const { client_id, redirect_uri, code_challenge, code_challenge_method } =
      req.query;
    const userId = req.session.userId;
    if (!userId) {
      return res.status(401).send('Not authenticated');
    }
    const reg = getClient(client_id);
    if (!reg || reg.redirectUri !== redirect_uri) {
      return res.status(400).send('Unknown client or redirect URI mismatch');
    }
    if (code_challenge_method !== 'S256' || !isValidPkceChallenge(code_challenge)) {
      return res.status(400).send('PKCE required (S256)');
    }

    // Stash the pending flow; do NOT contact the upstream provider yet.
    req.session.pending = {
      clientId: reg.id,
      redirectUri: reg.redirectUri,
      mcpCodeChallenge: code_challenge,
    };

    // Per-client consent gate: forward to upstream ONLY if this user has
    // already consented for THIS specific client. Otherwise show the
    // bridge-owned consent screen first.
    if (!hasConsent(userId, reg.id)) {
      const ticket = issueConsentTicket(config.SESSION_SECRET, userId, reg.id);
      audit('auth.consent.prompt', { cid: req.cid, client_id: reg.id });
      res.set('Content-Type', 'text/html');
      return res.send(
        `<!doctype html><html><body>` +
          `<h1>Authorize access</h1>` +
          `<p>Allow <b>${escapeHtml(reg.name)}</b> to access ` +
          `${escapeHtml(config.PROVIDER_DISPLAY_NAME)} on your behalf?</p>` +
          `<form method="POST" action="/auth/consent">` +
          `<input type="hidden" name="client_id" value="${escapeHtml(reg.id)}">` +
          `<input type="hidden" name="ticket" value="${escapeHtml(ticket)}">` +
          `<button type="submit" name="decision" value="approve">Approve</button>` +
          `<button type="submit" name="decision" value="deny">Deny</button>` +
          `</form></body></html>`,
      );
    }

    return startUpstream(req, res);
  });

  // Consent decision sink. Records persisted per-(user, client) consent,
  // then continues the flow. A forged or wrong-client ticket is rejected.
  app.post('/auth/consent', (req, res) => {
    const userId = req.session.userId;
    const pending = req.session.pending;
    const { client_id, ticket, decision } = req.body || {};
    if (!userId || !pending || pending.clientId !== client_id) {
      return res.status(400).send('No matching pending authorization');
    }
    if (!verifyConsentTicket(config.SESSION_SECRET, ticket, userId, client_id)) {
      return res.status(400).send('Invalid consent ticket');
    }
    if (decision !== 'approve') {
      delete req.session.pending;
      return res.status(200).send('Authorization denied');
    }
    recordConsent(userId, client_id);
    audit('auth.consent.granted', { cid: req.cid, client_id });
    return startUpstream(req, res);
  });

  function startUpstream(req, res) {
    const { verifier, challenge } = pkcePair();
    const state = randomState();
    const pending = req.session.pending;
    req.session.flow = {
      userId: req.session.userId,
      clientId: pending.clientId,
      redirectUri: pending.redirectUri,
      codeVerifier: verifier,
      mcpCodeChallenge: pending.mcpCodeChallenge,
      state,
    };
    delete req.session.pending;
    const url = getProviderClient(pending.clientId).buildAuthorizeUrl({
      redirectUri: callbackUrl(),
      state,
      codeChallenge: challenge,
    });
    audit('auth.authorize.start', { cid: req.cid, client_id: pending.clientId });
    res.redirect(url);
  }

  app.get('/auth/provider-callback', async (req, res) => {
    const { code, state } = req.query;
    const flow = req.session.flow;
    if (!flow) return res.status(400).send('No active flow');
    if (typeof code !== 'string' || code.length === 0 || code.length > 2048) {
      return res.status(400).send('Invalid code');
    }
    if (typeof state !== 'string' || state !== flow.state) {
      return res.status(400).send('State mismatch');
    }
    // Re-verify persisted per-(user, client) consent before minting a code.
    // Defends against a flow whose consent was revoked mid-request.
    if (!hasConsent(flow.userId, flow.clientId)) {
      delete req.session.flow;
      return res.status(403).send('No consent on record for this client');
    }

    let upstreamTokens;
    try {
      upstreamTokens = await getProviderClient(flow.clientId).exchangeCode({
        code,
        redirectUri: callbackUrl(),
        codeVerifier: flow.codeVerifier,
      });
    } catch {
      return res.status(502).send('Upstream exchange failed');
    }

    const bridgeCode = issueCode({
      clientId: flow.clientId,
      upstreamTokens,
      mcpCodeChallenge: flow.mcpCodeChallenge,
    });

    audit('auth.provider.callback.ok', {
      cid: req.cid,
      client_id: flow.clientId,
    });
    delete req.session.flow;
    res.redirect(`${flow.redirectUri}?code=${encodeURIComponent(bridgeCode)}`);
  });

  app.post('/auth/token', (req, res) => {
    const { client_id, client_secret, code, code_verifier } = req.body || {};
    if (typeof client_id !== 'string' || typeof code !== 'string') {
      return res.status(400).json({ error: 'client_id and code required' });
    }
    if (!verifyClientCredentials(client_id, client_secret)) {
      return res.status(401).json({ error: 'invalid client credentials' });
    }
    const body = verifyCode(code, client_id);
    if (!body) {
      return res.status(400).json({ error: 'invalid or expired code' });
    }
    if (!verifyMcpPkce(code_verifier, body.cc)) {
      return res.status(400).json({ error: 'PKCE verification failed' });
    }
    const accessToken = issueAccessToken({ clientId: client_id });
    audit('auth.token.issued', { cid: req.cid, client_id });
    res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 3600 });
  });
}