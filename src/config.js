function requireEnv(name) {
  const v = process.env[name];
  if (!v || v.length === 0) {
    throw new Error(`${name} is required`);
  }
  return v;
}

function requireUrl(name, { allowLocalhostHttp = false } = {}) {
  const v = requireEnv(name);
  let u;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`${name} must be a valid URL`);
  }
  if (u.protocol === 'https:') return v;
  if (
    allowLocalhostHttp &&
    u.protocol === 'http:' &&
    (u.hostname === 'localhost' || u.hostname === '127.0.0.1')
  ) {
    return v;
  }
  throw new Error(`${name} must use HTTPS (or localhost http for development)`);
}

export const config = Object.freeze({
  PORT: Number(process.env.PORT || 8787),
  SESSION_SECRET: requireEnv('SESSION_SECRET'),
  BRIDGE_CODE_KEY: requireEnv('BRIDGE_CODE_KEY'),
  ADMIN_KEY: requireEnv('ADMIN_KEY'),
  TOOL_SIGNING_KEY: requireEnv('TOOL_SIGNING_KEY'),
  PROVIDER_AUTHORIZE_URL: requireUrl('PROVIDER_AUTHORIZE_URL', {
    allowLocalhostHttp: true,
  }),
  PROVIDER_TOKEN_URL: requireUrl('PROVIDER_TOKEN_URL', {
    allowLocalhostHttp: true,
  }),
  PROVIDER_DISPLAY_NAME: process.env.PROVIDER_DISPLAY_NAME || 'the upstream provider',
  PUBLIC_BASE_URL: requireUrl('PUBLIC_BASE_URL', { allowLocalhostHttp: true }),
  ALLOWED_ORIGINS: (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  ALLOWED_HOSTS: (process.env.ALLOWED_HOSTS || '127.0.0.1:8787,localhost:8787')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
});
