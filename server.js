import { randomUUID } from 'node:crypto';
import { readFileSync, mkdirSync } from 'node:fs';
import { createServer as http } from 'node:http';
import { createServer as https } from 'node:https';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { authentication, requestSource } from './auth.js';
import { credentials, keysFrom, mac } from './security.js';
import { openDatabase } from './storage.js';

const authenticatedRoles = ['customer', 'admin'];
const portalFiles = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/assets/portal.css', ['portal.css', 'text/css; charset=utf-8']],
  ['/assets/portal.js', ['portal.js', 'text/javascript; charset=utf-8']],
].map(([route, [name, type]]) => [
  route, { type, body: readFileSync(new URL('./web/' + name, import.meta.url)) },
]));

function limiter(now) {
  const buckets = new Map();
  const windowMs = 15 * 60_000;
  let sweepAt = 0;

  return (key, limit) => {
    const at = now();
    if (at >= sweepAt) {
      for (const [name, bucket] of buckets) {
        if (at >= bucket.until) buckets.delete(name);
      }
      sweepAt = at + 60_000;
    }
    let bucket = buckets.get(key);
    if (!bucket || at >= bucket.until) {
      if (!bucket && buckets.size >= 20_000) return false;
      bucket = { until: at + windowMs, attempts: 0 };
      buckets.set(key, bucket);
    }
    if (bucket.attempts >= limit) return false;
    bucket.attempts += 1;
    return true;
  };
}

async function readJson(req) {
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    return { error: 415 };
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    bytes += chunk.length;
    if (bytes > 4096) return { error: 413 };
    chunks.push(chunk);
  }
  try {
    return { value: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
  } catch {
    return { error: 400 };
  }
}

export function createApp({ db, keys, origin, tls, now = Date.now }) {
  const auth = authentication(db, keys, now);
  const consume = limiter(now);
  const cookieName = tls ? '__Host-securefin' : 'securefin_demo';
  const cookie = (token, expired = false) =>
    `${cookieName}=${token}; Path=/; HttpOnly; SameSite=Strict${tls ? '; Secure' : ''}${expired ? '; Max-Age=0' : ''}`;
  const create = tls ? (options, handler) => https({ ...options, ...tls, minVersion: 'TLSv1.3' }, handler) : http;
  let active = 0;

  return create({ requestTimeout: 10_000, headersTimeout: 5_000 }, async (req, res) => {
    requestSource.enterWith(req.socket.remoteAddress ?? null);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (tls) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

    function send(status, value) {
      res.statusCode = status;
      if (value === undefined) return res.end();
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify(value));
    }

    try {
           if (req.headers.host !== new URL(origin).host) return send(400, { error: 'Invalid host' });
      const method = req.method;
      const ip = req.socket.remoteAddress;
      if (!consume('requests:' + ip, 240)) return send(429, { error: 'Try again later' });
      // F7: a malformed request target is the client's mistake (400), not a server error (500).
      const target = URL.parse(req.url, origin);
      if (!target) return send(400, { error: 'Invalid request target' });
      const path = target.pathname;
      const token = (req.headers.cookie ?? '').split(';').map((part) => part.trim())
        .find((part) => part.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
      const validToken = /^[a-f0-9]{64}$/.test(token ?? '') ? token : null;

      const asset = method === 'GET' && portalFiles.get(path);
      if (asset) {
        res.setHeader('Content-Type', asset.type);
        res.setHeader('Content-Security-Policy',
          "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
        return res.end(asset.body);
      }
      if (method === 'POST' && req.headers.origin !== origin) {
        auth.audit('origin_denied');
        return send(403, { error: 'Forbidden' });
      }

      if (method === 'POST' && ['/register', '/login'].includes(path)) {
        res.setHeader('Connection', 'close');
        if (!consume(path + ':' + ip, path === '/login' ? 30 : 10)) {
          auth.audit('auth_rate_limited');
          return send(429, { error: 'Try again later' });
        }
        const body = await readJson(req);
        if (body.error) return send(body.error, { error: 'Invalid request body' });
        const registration = path === '/register';
        const account = credentials(body.value, registration);
        if (!account) {
          auth.audit(registration ? 'registration_rejected' : 'login_failure');
          return send(registration ? 400 : 401, {
            error: registration ? 'Invalid registration details' : 'Invalid credentials',
          });
        }
        if (active >= 4 || (!registration &&
            !consume('account:' + mac(keys.lookup, account.email), 100))) {
          auth.audit('auth_rate_limited');
          return send(429, { error: 'Try again later' });
        }
        active += 1;
        try {
          if (registration) {
            const created = await auth.register(account);
            if (!created) return send(409, { error: 'An account already exists with this email address.' });
            return send(202, { message: 'Account created' });
          }
          const newToken = await auth.login(account, validToken);
          if (!newToken) return send(401, { error: 'Invalid credentials' });
          res.setHeader('Set-Cookie', cookie(newToken));
          return send(200, { message: 'Signed in' });
        } finally {
          active -= 1;
        }
      }

      const isLogout = method === 'POST' && path === '/logout';
      const isMe = method === 'GET' && path === '/me';
      const isAdmin = method === 'GET' && path === '/admin';
      const owner = method === 'GET' && /^\/accounts\/([a-f0-9-]{36})$/.exec(path);
      if (!isLogout && !isMe && !isAdmin && !owner) return send(404, { error: 'Not found' });

      const roles = isAdmin ? ['admin'] : owner ? ['customer'] : authenticatedRoles;
      const result = auth.authorize(validToken, roles, owner?.[1], isLogout);
      if (result.status === 401) {
        res.setHeader('Set-Cookie', cookie('', true));
        return send(401, { error: 'Authentication required' });
      }
      if (result.status === 403) return send(403, { error: 'Forbidden' });
      if (isLogout) {
        res.setHeader('Set-Cookie', cookie('', true));
        return send(204);
      }
      return send(200, { accountId: result.accountId, role: result.role });
    } catch (error) {
      // ASVS 16.3.4: log unexpected errors with a reference; ASVS 16.5.1: tell the user only the reference.
      const incident = randomUUID();
      console.error(`SecureFin request failed. Incident ${incident}: ${error?.name ?? 'Error'}`);
      try {
        auth.audit('internal_error');
      } catch {
        console.error(`Incident ${incident}: audit log unavailable.`);
      }
      if (!res.headersSent) send(500, { error: 'Internal server error', incident });
      else res.end();
    }
  });
}

export function databasePath() {
  const path = resolve(process.env.SECUREFIN_DB ?? 'data/securefin.sqlite');
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  return path;
}

function start() {
  const keys = keysFrom(process.env.SECUREFIN_MASTER_KEY);
  const demo = process.env.SECUREFIN_HTTP_DEMO === '1';
  const port = Number(process.env.SECUREFIN_PORT ?? (demo ? 8080 : 8443));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid SECUREFIN_PORT.');
  const tls = demo ? null : {
    key: readFileSync(process.env.SECUREFIN_TLS_KEY),
    cert: readFileSync(process.env.SECUREFIN_TLS_CERT),
  };
  const origin = `${demo ? 'http://127.0.0.1' : 'https://localhost'}${port === (demo ? 80 : 443) ? '' : ':' + port}`;
  const db = openDatabase(databasePath());
  const app = createApp({ db, keys, origin, tls });
  app.listen(port, '127.0.0.1', () => console.log(`SecureFin listening at ${origin}`));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) start();
