# osprey-mcp

A typed MCP server with one tool (`osprey.echo`) and an OAuth bridge to an
upstream identity provider. The bridge is built to the MCP authorization
security best practices: it defends against the OAuth Confused Deputy attack
with per-client upstream registration and per-(user, client) consent.

## Confused Deputy defenses

- **Unique upstream client per MCP client.** Each registered MCP client is
  provisioned its own upstream `client_id` (RFC 7591 dynamic client
  registration). The bridge never shares one static upstream client_id
  across MCP clients, so an upstream consent cookie for one client cannot
  be reused by another.
- **Per-(user, client) consent, stored.** Before redirecting the user to
  the upstream provider, the bridge shows its own consent screen naming the
  requesting MCP client and records the decision keyed by
  `(user_id, mcp_client_id)`.
- **Consent re-checked on callback.** The provider callback verifies a
  persisted consent record for the exact `(user, client)` pair before
  minting a bridge code. Session state set by the same flow is not
  sufficient.

## Other controls

- MCP-client PKCE (S256) on `/auth/authorize`, verified on `/auth/token`.
- Upstream PKCE (S256) per flow; 128-bit session-bound `state` verified on
  callback.
- Bridge codes: HMAC-signed, 60s TTL, single-use, client-bound.
- `/auth/token`: client_id + client_secret (constant-time) + matching PKCE.
- Bearer access tokens: HMAC-signed, expiry- and client-bound.
- Admin-only client registration (`X-Admin-Key`).
- Origin/Host allowlist; strict env loader (no fallbacks); rate limiting;
  timeouts; body-size limits; structured audit log with redaction;
  127.0.0.1 binding.

## Endpoints

| Method | Path                       | Auth                | Purpose                          |
| -----: | :------------------------- | :------------------ | :------------------------------- |
|    GET | `/healthz`                 | none                | Health probe                     |
|   POST | `/tools/list`              | Bearer              | List MCP tools (signed manifest) |
|   POST | `/tools/call`              | Bearer              | Invoke an MCP tool               |
|   POST | `/auth/login`              | session             | Establish user identity          |
|   POST | `/auth/clients`            | `X-Admin-Key`       | Register an MCP client           |
|    GET | `/auth/authorize`          | session             | Begin authorization (consent)    |
|   POST | `/auth/consent`            | session             | Record per-client consent        |
|    GET | `/auth/provider-callback`  | session             | Provider redirect target         |
|   POST | `/auth/token`              | client creds + PKCE | Exchange a bridge-issued code    |

## Running

```bash
npm install
SESSION_SECRET=$(openssl rand -hex 32) \
BRIDGE_CODE_KEY=$(openssl rand -hex 32) \
ADMIN_KEY=$(openssl rand -hex 32) \
TOOL_SIGNING_KEY=$(openssl rand -hex 32) \
PROVIDER_AUTHORIZE_URL=https://provider.example/authorize \
PROVIDER_TOKEN_URL=https://provider.example/token \
PROVIDER_DISPLAY_NAME="Example Provider" \
PUBLIC_BASE_URL=https://mcp.example \
ALLOWED_ORIGINS=https://app.example \
ALLOWED_HOSTS=mcp.example \
npm start
```
