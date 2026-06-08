import express from 'express';
import session from 'express-session';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import { config } from './config.js';
import { listTools, callTool } from './tools.js';
import { mountAuth } from './integrations/auth-routes.js';
import { originHostGuard } from './middleware/origin-host.js';
import {
  requireBearer,
  requireAdminKey,
} from './middleware/bearer-auth.js';
import { audit, correlationMiddleware } from './observability/audit.js';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', false);

app.use(correlationMiddleware);
app.use(originHostGuard);

app.use(express.json({ limit: '32kb' }));
app.use(express.urlencoded({ extended: false, limit: '32kb' }));
app.use(cookieParser(config.SESSION_SECRET));
app.use(
  session({
    name: 'osprey_sid',
    secret: config.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
    },
  })
);

const globalLimiter = rateLimit({
  windowMs: 60_000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
});
const authLimiter = rateLimit({
  windowMs: 60_000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(globalLimiter);

app.get('/healthz', (_req, res) => res.json({ ok: true }));

app.post('/tools/list', requireBearer, (req, res) => {
  audit('tools.list', { cid: req.cid, client_id: req.auth.clientId });
  res.json(listTools());
});

app.post('/tools/call', requireBearer, (req, res) => {
  const result = callTool(req.body);
  audit('tools.call', {
    cid: req.cid,
    client_id: req.auth.clientId,
    tool: req.body?.name,
    ok: !result.error,
  });
  if (result.error) return res.status(400).json(result);
  res.json(result);
});

app.use('/auth', authLimiter);
mountAuth(app, requireAdminKey);

app.use((err, _req, res, _next) => {
  audit('http.error', { message: err?.message });
  res.status(500).json({ error: 'internal error' });
});

const server = app.listen(config.PORT, '127.0.0.1', () => {
  audit('server.start', { port: config.PORT });
});
server.setTimeout(15_000);
server.headersTimeout = 20_000;
server.requestTimeout = 30_000;
