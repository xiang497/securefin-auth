import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { request as http } from 'node:http';
import { request as https } from 'node:https';
import { connect as connectSocket } from 'node:net';
import { test } from 'node:test';
import { connect as connectTls } from 'node:tls';
import { authentication } from './auth.js';
import { keysFrom } from './security.js';
import { createApp } from './server.js';
import { openDatabase } from './storage.js';

const passphrase = 'A demonstration passphrase only';
const customer = { email: 'customer@example.test', password: passphrase };
const admin = { email: 'admin@example.test', password: passphrase };
const certFile = process.env.SECUREFIN_TEST_CERT;
const tls = certFile ? {
  cert: readFileSync(certFile), key: readFileSync(process.env.SECUREFIN_TEST_KEY),
} : null;
const trustedCA = process.env.SECUREFIN_TEST_CA ? readFileSync(process.env.SECUREFIN_TEST_CA) : tls?.cert;

test('SecureFin HTTP interface', async (t) => {
  const keys = keysFrom(randomBytes(32).toString('hex'));
  const db = openDatabase(':memory:');
  let clock = Date.now();
  const auth = authentication(db, keys, () => clock);
  await auth.provisionAdmin(admin);
  const pipe = tls && process.platform === 'win32'
    ? '\\\\.\\pipe\\securefin-' + randomUUID()
    : null;
  let port = 8443;
  if (!pipe) {
    const probe = createApp({ db, keys, origin: '', tls });
    probe.listen(0, '127.0.0.1');
    await once(probe, 'listening');
    port = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));
  }
  const origin = `${tls ? 'https' : 'http'}://localhost:${port}`;
  const server = createApp({ db, keys, origin, tls, now: () => clock });
  if (pipe) server.listen(pipe);
  else server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  });

  function call(path, { body, cookie, method = body ? 'POST' : 'GET', source = origin } = {}) {
    return new Promise((resolve, reject) => {
      const request = tls ? https : http;
      const data = body && JSON.stringify(body);
      const req = request({
        host: '127.0.0.1', port, servername: 'localhost', ca: trustedCA,
        ...(pipe && {
          createConnection: () => connectTls({
            socket: connectSocket(pipe), servername: 'localhost', ca: trustedCA,
          }),
        }),
        method, path,
        headers: {
          Host: 'localhost:' + port, Origin: source,
          ...(data && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }),
          ...(cookie && { Cookie: cookie }),
        },
      }, (res) => {
        const chunks = [];
        const protocol = res.socket?.getProtocol?.();
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString();
          resolve({
            status: res.statusCode, headers: res.headers, payload: text ? JSON.parse(text) : null,
            cookie: res.headers['set-cookie']?.[0]?.split(';')[0],
            protocol,
          });
        });
      });
      req.on('error', reject);
      req.end(data);
    });
  }

  let previousCookie;
  let customerId;
  await t.test('customer registration and login persist protected credentials and issue a cookie', async () => {
    assert.equal((await call('/register', { body: customer })).status, 202);
    const registered = db.prepare('SELECT * FROM accounts WHERE id NOT IN (SELECT account FROM roles WHERE role = ?)').get('admin');
    assert.match(registered.verifier, /^[a-f0-9]{64}$/);
    assert.match(registered.salt, /^[a-f0-9]{32}$/);
    assert.doesNotMatch(JSON.stringify(registered), /customer@example|demonstration/i);

    const duplicate = await call('/register', {
      body: { email: ' CUSTOMER@example.test ', password: 'Another synthetic passphrase' },
    });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.payload.error, 'An account already exists with this email address.');
    assert.equal(db.prepare('SELECT count(*) AS count FROM accounts').get().count, 2);
    assert.deepEqual(db.prepare('SELECT * FROM accounts WHERE id = ?').get(registered.id), registered);

    const login = await call('/login', { body: customer });
    assert.equal(login.status, 200);
    assert.match(login.headers['set-cookie'][0], /HttpOnly; SameSite=Strict/);
    if (tls) {
      assert.match(login.headers['set-cookie'][0], /^__Host-securefin=.*; Secure$/);
      assert.equal(login.protocol, 'TLSv1.3');
      assert.equal(login.headers['strict-transport-security'], 'max-age=31536000; includeSubDomains');
    }
    previousCookie = login.cookie;
    const me = await call('/me', { cookie: previousCookie });
    assert.equal(me.status, 200);
    assert.equal(me.payload.role, 'customer');
    customerId = me.payload.accountId;
    assert.equal((await call('/accounts/' + customerId, { cookie: previousCookie })).status, 200);
  });

  await t.test('registration rejects role fields and cross-origin writes', async () => {
    assert.equal((await call('/register', { body: { ...customer, role: 'admin' } })).status, 400);
    assert.equal((await call('/logout', {
      method: 'POST', cookie: previousCookie, source: 'https://other.example.test',
    })).status, 403);
  });

  await t.test('wrong and unknown credentials get the same response', async () => {
    const wrong = await call('/login', { body: { ...customer, password: 'incorrect' } });
    const unknown = await call('/login', { body: { ...customer, email: 'unknown@example.test' } });
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.deepEqual(wrong.payload, unknown.payload);
  });

  await t.test('only admins enter admin route and customers can read only their own account', async () => {
    assert.equal((await call('/admin')).status, 401);
    assert.equal((await call('/admin', { cookie: previousCookie })).status, 403);
    const login = await call('/login', { body: admin });
    assert.equal(login.status, 200);
    const result = await call('/admin', { cookie: login.cookie });
    assert.equal(result.status, 200);
    assert.equal(result.payload.role, 'admin');
    assert.notEqual(result.payload.accountId, customerId);
    assert.equal((await call('/accounts/' + result.payload.accountId, { cookie: previousCookie })).status, 403);
  });

  await t.test('re-authentication rotates the token and logout revokes it', async () => {
    const login = await call('/login', { body: customer, cookie: previousCookie });
    assert.equal(login.status, 200);
    assert.notEqual(login.cookie, previousCookie);
    assert.equal((await call('/me', { cookie: previousCookie })).status, 401);
    assert.equal((await call('/logout', { method: 'POST', cookie: login.cookie })).status, 204);
    assert.equal((await call('/me', { cookie: login.cookie })).status, 401);
  });

  await t.test('idle and absolute expiry revoke active sessions', async () => {
    let login = await call('/login', { body: customer });
    assert.equal(login.status, 200);
    clock += 15 * 60_000;
    assert.equal((await call('/me', { cookie: login.cookie })).status, 401);

    login = await call('/login', { body: customer });
    assert.equal(login.status, 200);
    for (let interval = 1; interval <= 48; interval += 1) {
      clock += 10 * 60_000;
      assert.equal((await call('/me', { cookie: login.cookie })).status, interval === 48 ? 401 : 200);
    }
  });

  await t.test('role and record integrity are checked on every protected request', async () => {
    let login = await call('/login', { body: customer });
    assert.equal(login.status, 200);
    db.prepare("UPDATE roles SET role = 'admin' WHERE account = ?").run(customerId);
    assert.equal((await call('/admin', { cookie: login.cookie })).status, 401);
    db.prepare("UPDATE roles SET role = 'customer' WHERE account = ?").run(customerId);

    login = await call('/login', { body: customer });
    assert.equal(login.status, 200);
    db.prepare("UPDATE sessions SET mac = '' WHERE account = ?").run(customerId);
    assert.equal((await call('/me', { cookie: login.cookie })).status, 401);
  });

  await t.test('every response sends referrer and content-security policies', async () => {
    const response = await call('/me');
    assert.equal(response.headers['referrer-policy'], 'no-referrer');
    assert.match(response.headers['content-security-policy'], /object-src 'none'/);
    assert.match(response.headers['content-security-policy'], /base-uri 'none'/);
  });
  
  await t.test('audit entries record the client IP and stay verifiable', async () => {
    await call('/login', { body: { ...customer, password: 'incorrect' } });
    const last = db.prepare('SELECT event, ip FROM audit ORDER BY id DESC LIMIT 1').get();
    assert.equal(last.event, 'login_failure');
    assert.equal(last.ip, pipe ? null : '127.0.0.1');
    assert.equal(auth.verifyAudit(), true);
  });
  
  await t.test('unexpected errors return only an incident ID and are audited', async () => {
    const login = await call('/login', { body: customer });
    db.exec('ALTER TABLE sessions RENAME TO sessions_hidden');
    const failed = await call('/me', { cookie: login.cookie });
    db.exec('ALTER TABLE sessions_hidden RENAME TO sessions');
    assert.equal(failed.status, 500);
    assert.deepEqual(Object.keys(failed.payload), ['error', 'incident']);
    assert.equal(failed.payload.error, 'Internal server error');
    assert.match(failed.payload.incident, /^[0-9a-f-]{36}$/);
    assert.equal(db.prepare('SELECT event FROM audit ORDER BY id DESC LIMIT 1').get().event, 'internal_error');
  });
    await t.test('malformed request targets get 400 and no internal_error entry', async () => {
    const errors = () => db.prepare("SELECT count(*) AS count FROM audit WHERE event = 'internal_error'").get().count;
    const before = errors();
    for (const path of ['//', 'http://[', '//x:99999999/']) {
      assert.equal((await call(path)).status, 400);
    }
    assert.equal(errors(), before);
  });
  await t.test('login limits and append-only audit controls apply', async () => {
    clock += 15 * 60_000;
    for (let attempt = 0; attempt < 30; attempt += 1) {
      assert.equal((await call('/login', { body: {} })).status, 401);
    }
    assert.equal((await call('/login', { body: customer })).status, 429);
    assert.equal(auth.verifyAudit(), true);
    assert.throws(() => db.exec('DELETE FROM audit'), /append-only/);
    assert.throws(() => db.exec("UPDATE audit SET event = 'forged'"), /append-only/);
    assert.doesNotMatch(JSON.stringify(db.prepare('SELECT * FROM audit').all()), /@example|demonstration/);
  });
});
