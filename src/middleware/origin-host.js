import { config } from '../config.js';

export function originHostGuard(req, res, next) {
  const host = req.headers.host;
  if (!host || !config.ALLOWED_HOSTS.includes(host)) {
    return res.status(400).json({ error: 'invalid Host header' });
  }
  const origin = req.headers.origin;
  if (origin) {
    if (!config.ALLOWED_ORIGINS.includes(origin)) {
      return res.status(403).json({ error: 'origin not allowed' });
    }
  }
  next();
}
