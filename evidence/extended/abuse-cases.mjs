// SecureFin Q4 abuse-case runner. Attacks the real server.js process from outside and then
// inspects its database. Each case prints what was sent, what came back, and PASS or FAIL.
//
//   node evidence/extended/abuse-cases.mjs            run every case
//   node evidence/extended/abuse-cases.mjs AC-05      run one case
//
// Set SECUREFIN_TEST_CERT and SECUREFIN_TEST_KEY to run over TLS 1.3; otherwise HTTP demo mode is used.
// Uses 127.0.0.x source addresses to simulate several attackers (works on Windows and Linux).
// Synthetic data only. Never point this at a system you do not own.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes, argon2Sync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request as http } from 'node:http';
import { request as https } from 'node:https';
import { connect as netConnect } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { connect as tlsConnect } from 'node:tls';
import { fileURLToPath } from 'node:url';

const app = resolve(process.env.SECUREFIN_APP ?? join(dirname(fileURLToPath(import.meta.url)), '..'));
const cert = process.env.SECUREFIN_TEST_CERT;
const tls = Boolean(cert);
const ca = tls ? readFileSync(cert) : undefined;
const port = Number(process.env.SECUREFIN_TEST_PORT ?? 18443);
const host = tls ? `localhost:${port}` : `127.0.0.1:${port}`;
const origin = `${tls ? 'https' : 'http'}://${host}`;
const cookieName = tls ? '__Host-securefin' : 'securefin_demo';
const GOOD = 'correct horse battery staple';
const alice = { email: 'alice@example.test', password: GOOD };
const bob = { email: 'bob@example.test', password: 'a different long passphrase' };
const boss = { email: 'boss@example.test', password: 'administrator demo passphrase' };

async function boot() {
  const dir = mkdtempSync(join(tmpdir(), 'securefin-q4-'));
  const env = {
    ...process.env, SECUREFIN_MASTER_KEY: randomBytes(32).toString('hex'), SECUREFIN_DB: join(dir, 'db.sqlite'),
    SECUREFIN_PORT: String(port), SECUREFIN_HTTP_DEMO: tls ? '0' : '1',
    SECUREFIN_TLS_CERT: cert ?? '', SECUREFIN_TLS_KEY: process.env.SECUREFIN_TEST_KEY ?? '',
  };
  const made = spawnSync(process.execPath, ['admin.js', 'create', boss.email], { cwd: app, env, input: boss.password });
  if (made.status !== 0) throw new Error('admin provisioning failed: ' + made.stderr);
  const child = spawn(process.execPath, ['server.js'], { cwd: app, env });
  let log = '';
  child.stderr.on('data', (d) => { log += d; });
  await new Promise((ok, no) => { child.stdout.once('data', ok); child.once('exit', () => no(new Error(log))); });
  const open = [];
  return {
    env, log: () => log,
    db() { const db = new DatabaseSync(env.SECUREFIN_DB); open.push(db); return db; },
    cli: (...args) => spawnSync(process.execPath, ['admin.js', ...args], { cwd: app, env }),
    async stop() { const gone = new Promise((r) => child.once('exit', r)); child.kill(); await gone;
      for (const db of open) if (db.isOpen) db.close(); // Windows cannot delete a file that is still open
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); },
  };
}

function call(path, { body, raw, cookie, method = body || raw ? 'POST' : 'GET', from = '127.0.0.1', headers = {} } = {}) {
  return new Promise((ok, no) => {
    const data = raw ?? (body && JSON.stringify(body));
    const began = performance.now();
    const req = (tls ? https : http)({
      host: '127.0.0.1', port, servername: 'localhost', ca, localAddress: from, agent: false, method, path,
      headers: {
        Host: host, Origin: origin,
        ...(data && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }),
        ...(cookie && { Cookie: `${cookieName}=${cookie}` }), ...headers,
      },
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => ok({
        status: res.statusCode, headers: res.headers, text, ms: performance.now() - began,
        token: /=([a-f0-9]{64});/.exec(res.headers['set-cookie']?.[0] ?? '')?.[1],
      }));
    });
    req.on('error', no);
    req.end(data);
  });
}
const rawRequest = (target) => new Promise((ok) => {
  const s = tls ? tlsConnect({ host: '127.0.0.1', port, servername: 'localhost', ca }) : netConnect(port, '127.0.0.1');
  let text = '';
  s.on('data', (d) => { text += d; });
  s.on('close', () => ok(text));
  s.write(`GET ${target} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
});
const tally = (list) => Object.entries(list.reduce((t, r) => ({ ...t, [r.status]: (t[r.status] ?? 0) + 1 }), {}))
  .map(([s, n]) => `${s} x${n}`).join(', ');
const median = (v) => [...v].sort((a, b) => a - b)[Math.floor(v.length / 2)];
const ip = (n) => `127.${1 + (n >> 16)}.${(n >> 8) & 255}.${n & 255}`;

let failures = 0;
const summary = [];
let current;
const say = (text) => console.log('    ' + text);
function check(label, ok) {
  if (!ok) { failures += 1; current.ok = false; }
  console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${label}`);
}

const cases = [
  ['AC-01', 'R01', 'Credential stuffing from one source', async () => {
    await call('/register', { body: alice });
    const tries = [];
    for (let i = 0; i < 40; i += 1) tries.push(await call('/login', { body: { ...alice, password: 'guess number ' + i } }));
    say(`40 wrong passwords from 127.0.0.1 -> ${tally(tries)}; first 429 at attempt ${tries.findIndex((r) => r.status === 429) + 1}`);
    check('guessing stops at 30 attempts per source', tries.slice(0, 30).every((r) => r.status === 401) && tries.slice(30).every((r) => r.status === 429));
    const list = [];
    for (const p of ['password', '123456789012345', 'PasswordPassword', 'qwertyuiopasdfg']) list.push([p, (await call('/register', { body: { email: 'x@example.test', password: p }, from: '127.0.0.9' })).status]);
    say('weak passwords at registration -> ' + list.map((x) => x.join(': ')).join(', '));
    check('weak and common passwords are refused', list.every((x) => x[1] === 400));
  }],
  ['AC-02', 'R01, R06', 'Targeted lockout of a customer by several sources', async () => {
    await call('/register', { body: alice });
    const tries = [];
    for (let i = 0; i < 100; i += 1) tries.push(await call('/login', { body: { ...alice, password: 'wrong guess ' + i }, from: ip(1 + (i % 4)) }));
    say(`100 wrong passwords for alice from 4 sources -> ${tally(tries)}`);
    const real = await call('/login', { body: alice, from: ip(50) });
    say(`alice signs in from a clean source with the right password -> ${real.status} ${real.text}`);
    check('the real customer can still sign in during the attack', real.status === 200);
  }],
  ['AC-03', 'R03', 'SQL injection and malformed input', async (s) => {
    await call('/register', { body: alice });
    const before = s.db().prepare('SELECT count(*) n FROM accounts').get().n;
    const payloads = ["' OR '1'='1", "alice@example.test' --", "a@b.test'; DROP TABLE accounts;--", "' UNION SELECT id,salt,verifier FROM accounts--", 'a@b.test\u0000', '<script>alert(1)</script>@x.test', `${'a'.repeat(250)}@x.test`];
    let n = 0;
    for (const email of payloads) {
      const l = await call('/login', { body: { email, password: "' OR 1=1 --" } });
      const r = await call('/register', { body: { email, password: GOOD }, from: ip(++n) });
      say(`${JSON.stringify(email).slice(0, 52).padEnd(54)} login ${l.status}  register ${r.status}`);
      check('rejected without a server error', l.status === 401 && r.status === 400);
    }
    const pw = await call('/login', { body: { email: alice.email, password: "' OR '1'='1' --" } });
    check(`injection in the password field fails (${pw.status})`, pw.status === 401);
    const quote = await call('/register', { body: { email: "o'brien@example.test", password: GOOD }, from: ip(99) });
    check(`a legal address containing a quote is stored as data (${quote.status})`, quote.status === 202);
    const odd = [['not JSON', '{"email":'], ['array', '[]'], ['number as email', '{"email":1,"password":"x"}'], ['__proto__ key', '{"__proto__":{"role":"admin"},"email":"z@x.test","password":"' + GOOD + '"}'], ['5 KiB body', JSON.stringify({ email: 'z@x.test', password: 'p'.repeat(5000) })]];
    for (const [name, raw] of odd) { const r = await call('/register', { raw, from: ip(100) }); say(`${name} -> ${r.status}`); check(name + ' refused', [400, 413].includes(r.status)); }
    const after = s.db().prepare('SELECT count(*) n FROM accounts').get().n;
    check(`tables intact; accounts ${before} -> ${after} (only the legal one added)`, after === before + 1);
  }],
  ['AC-04', 'R07', 'Customer tries to become an administrator', async (s) => {
    const mass = await call('/register', { body: { ...alice, role: 'admin' } });
    say(`register with "role":"admin" -> ${mass.status}`);
    check('mass assignment refused', mass.status === 400);
    await call('/register', { body: alice }); await call('/register', { body: bob });
    const a = (await call('/login', { body: alice })).token; const b = (await call('/login', { body: bob })).token;
    const bobId = JSON.parse((await call('/me', { cookie: b })).text).accountId;
    const own = JSON.parse((await call('/me', { cookie: a })).text).accountId;
    for (const [name, path, headers] of [
      ['direct URL', '/admin'], ['role in query', '/admin?role=admin'], ['role headers', '/admin', { 'X-Role': 'admin', 'X-User-Role': 'admin' }],
      ['rewrite header', '/me', { 'X-Original-URL': '/admin', 'X-Rewrite-URL': '/admin' }], ['forged role cookie', '/admin', { Cookie: `${cookieName}=${a}; role=admin` }],
      ['upper case', '/ADMIN'], ['trailing slash', '/admin/'], ['dot segment', '/x/../admin'], ['encoded', '/%61dmin']]) {
      const r = await call(path, { cookie: a, headers });
      say(`${name.padEnd(20)} ${path.padEnd(20)} -> ${r.status} ${r.text}`);
      check('no administrator access', !/"role":"admin"/.test(r.text) && (r.status !== 200 || path === '/me'));
    }
    const idor = await call('/accounts/' + bobId, { cookie: a }); const mine = await call('/accounts/' + own, { cookie: a });
    say(`alice reads bob's account -> ${idor.status}; alice reads her own -> ${mine.status}`);
    check('another customer\'s record is refused, own record allowed', idor.status === 403 && mine.status === 200);
    const anon = await call('/admin'); check(`no session -> ${anon.status}`, anon.status === 401);
    const d = s.db().prepare("SELECT count(*) n FROM audit WHERE event='access_denied'").get().n;
    check(`every refusal is logged (${d} access_denied rows)`, d >= 6);
  }],
  ['AC-05', 'R02', 'Session theft, fixation and replay', async (s) => {
    await call('/register', { body: alice });
    const fixed = 'a'.repeat(64);
    const login = await call('/login', { body: alice, cookie: fixed });
    say('Set-Cookie: ' + login.headers['set-cookie'][0].replace(login.token, login.token.slice(0, 8) + '...'));
    check('attacker-chosen token is not adopted', login.token !== fixed && (await call('/me', { cookie: fixed })).status === 401);
    check('HttpOnly, SameSite=Strict' + (tls ? ', Secure, __Host-' : ' (Secure applies in HTTPS mode)'), /HttpOnly; SameSite=Strict/.test(login.headers['set-cookie'][0]) && (!tls || /^__Host-.*; Secure$/.test(login.headers['set-cookie'][0])));
    const second = await call('/login', { body: alice, cookie: login.token });
    const replayOld = await call('/me', { cookie: login.token });
    await call('/logout', { method: 'POST', cookie: second.token });
    const replayOut = await call('/me', { cookie: second.token });
    say(`replay after re-login -> ${replayOld.status}; replay after logout -> ${replayOut.status}`);
    check('rotated and logged-out tokens are dead', replayOld.status === 401 && replayOut.status === 401);
    const live = (await call('/login', { body: alice })).token;
    const stored = s.db().prepare('SELECT token_hash FROM sessions').all().map((r) => r.token_hash);
    const replayHash = await call('/me', { cookie: stored[0] });
    check(`database holds only SHA-256 of the token; replaying that hash -> ${replayHash.status}`, stored.includes(createHash('sha256').update(live).digest('hex')) && replayHash.status === 401);
    const csrf = await call('/logout', { method: 'POST', cookie: live, headers: { Origin: 'https://evil.example' } });
    check(`cross-site POST /logout -> ${csrf.status}`, csrf.status === 403 && (await call('/me', { cookie: live })).status === 200);
  }],
  ['AC-06', 'R08', 'Editing session rows in the database', async (s) => {
    await call('/register', { body: alice });
    const bossId = s.db().prepare("SELECT account FROM roles WHERE role='admin'").get().account;
    for (const [name, sql] of [['owner -> administrator', `UPDATE sessions SET account='${bossId}', role='admin'`], ['role -> admin', "UPDATE sessions SET role='admin'"], ['expiry pushed forward', 'UPDATE sessions SET started=started+60000, seen=seen+60000']]) {
      const t = (await call('/login', { body: alice })).token;
      const db = s.db(); db.exec(sql); db.close();
      const r = await call('/admin', { cookie: t });
      const left = s.db().prepare('SELECT count(*) n FROM sessions').get().n;
      say(`${name} -> ${r.status}, sessions left ${left}`);
      check('tampered session refused and destroyed', r.status === 401 && left === 0);
    }
  }],
  ['AC-07', 'R07, R08', 'Editing the role table in the database', async (s) => {
    await call('/register', { body: alice });
    const t = (await call('/login', { body: alice })).token;
    const db = s.db(); db.exec("UPDATE roles SET role='admin' WHERE role='customer'"); db.close();
    const live = await call('/admin', { cookie: t });
    check(`live session is killed (${live.status})`, live.status === 401);
    const again = (await call('/login', { body: alice })).token;
    const r = again ? await call('/admin', { cookie: again }) : { status: 'login refused', text: '' };
    say(`alice signs in again and opens /admin -> ${r.status} ${r.text}`);
    check('a role changed directly in the database is not trusted', r.status !== 200);
  }],
  ['AC-08', 'R04', 'Covering tracks in the audit log', async (s) => {
    await call('/register', { body: alice });
    await call('/login', { body: { ...alice, password: 'wrong' } });
    const last = s.db().prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 1').get();
    const aliceId = s.db().prepare("SELECT account FROM roles WHERE role='customer'").get().account;
    say(`failed login row: event=${last.event} ip=${last.ip} account=${last.account}`);
    check('a failed login names the targeted account', last.account === aliceId);
    const tryRun = (sql) => { const db = s.db(); try { db.exec(sql); return 'accepted'; } catch (e) { return e.message; } finally { db.close(); } };
    const verify = () => s.cli('verify-audit').stdout.toString().trim();
    const u = tryRun("UPDATE audit SET event='x'"); const d = tryRun('DELETE FROM audit');
    say(`UPDATE -> ${u}; DELETE -> ${d}; verify -> ${verify()}`);
    check('UPDATE and DELETE blocked', /append-only/.test(u) && /append-only/.test(d));
    tryRun("DROP TRIGGER audit_no_delete; DELETE FROM audit WHERE id=(SELECT max(id) FROM audit)");
    const cut = verify(); say('insider drops the trigger and deletes the newest row -> ' + cut);
    check('truncation of the newest rows is detected', /failed/.test(cut));
    tryRun("DROP TRIGGER audit_no_update; UPDATE audit SET event='login_success' WHERE id=1");
    const edited = verify(); say('insider drops the trigger and edits row 1 -> ' + edited);
    check('an edited row is detected', /failed/.test(edited));
  }],
  ['AC-09', 'R05', 'Stolen database file', async (s) => {
    await call('/register', { body: alice }); await call('/login', { body: alice });
    s.db().exec('PRAGMA wal_checkpoint'); const dump = readFileSync(s.env.SECUREFIN_DB).toString('latin1');
    check('no e-mail or passphrase in the raw file', !/alice@example|boss@example|horse battery/.test(dump));
    const row = s.db().prepare("SELECT a.* FROM accounts a JOIN roles r ON r.account=a.id WHERE r.role='customer'").get();
    const guess = argon2Sync('argon2id', { message: Buffer.from(GOOD), nonce: Buffer.from(row.salt, 'hex'), parallelism: 1, tagLength: 32, memory: 19456, passes: 2 }).toString('hex');
    say(`stored verifier ${row.verifier.slice(0, 16)}...  Argon2id(correct passphrase, stored salt) ${guess.slice(0, 16)}...`);
    check('even the correct passphrase cannot be confirmed without the pepper', guess !== row.verifier);
    const wrong = []; const unknown = [];
    for (let i = 0; i < 60; i += 1) {
      wrong.push(await call('/login', { body: { ...alice, password: 'wrong' }, from: ip(200 + i) }));
      unknown.push(await call('/login', { body: { email: 'nobody@example.test', password: 'wrong' }, from: ip(300 + i) }));
    }
    const w = median(wrong.map((r) => r.ms)); const u = median(unknown.map((r) => r.ms));
    say(`login timing, 60 each: wrong password ${w.toFixed(1)} ms, unknown e-mail ${u.toFixed(1)} ms (median)`);
    check('same reply and similar timing for unknown accounts', wrong[0].text === unknown[0].text && Math.abs(w - u) < 0.25 * w);
    const dup = await call('/register', { body: alice, from: ip(900) }); say(`registering an existing e-mail -> ${dup.status} ${dup.text}`);
    check('registration does not reveal existing accounts', dup.status !== 409);
  }],
  ['AC-10', 'R06', 'Login flood', async () => {
    await call('/register', { body: alice });
    const t = (await call('/login', { body: alice })).token;
    const idle = []; for (let i = 0; i < 20; i += 1) idle.push((await call('/me', { cookie: t })).ms);
    const flood = Promise.all(Array.from({ length: 200 }, (_, i) => call('/login', { body: { email: `u${i}@example.test`, password: 'x' }, from: ip(1 + i) })));
    const busy = []; for (let i = 0; i < 10; i += 1) busy.push((await call('/me', { cookie: t })).ms);
    const res = await flood;
    say(`200 simultaneous logins from 200 sources -> ${tally(res)}`);
    say(`GET /me median ${median(idle).toFixed(1)} ms idle, ${median(busy).toFixed(1)} ms during the flood`);
    check('excess hashing is shed with 429, no crash or 5xx', res.some((r) => r.status === 429) && res.every((r) => r.status < 500));
    let on = true; let n = 2000; const sent = [];
    const bots = Array.from({ length: 20 }, async () => { while (on) sent.push(await call('/login', { body: { email: `bot${n % 500}@x.test`, password: 'x' }, from: ip(n += 1) }).catch(() => ({ status: 'error' }))); });
    const genuine = [];
    for (let i = 0; i < 30; i += 1) { genuine.push(await call('/login', { body: alice, from: ip(500 + i) })); await new Promise((r) => setTimeout(r, 100)); }
    on = false; await Promise.all(bots);
    say(`sustained flood by 20 parallel clients (${sent.length} logins) -> 30 genuine logins by alice: ${tally(genuine)}`);
    check('genuine logins get through a sustained flood', genuine.every((r) => r.status === 200));
    const after = await call('/login', { body: alice, from: ip(999) });
    check(`service recovers straight away (${after.status})`, after.status === 200);
  }],
  ['AC-11', 'R06', 'Filling the rate-limiter table', async () => {
    const total = 20_000; const began = performance.now(); let ok = 0;
    for (let i = 0; i < total; i += 100) {
      const r = await Promise.all(Array.from({ length: 100 }, (_, k) => call('/', { from: ip(1 + i + k) })));
      ok += r.filter((x) => x.status === 200).length;
    }
    say(`${total} sources, one GET / each, in ${((performance.now() - began) / 1000).toFixed(0)} s -> ${ok} served`);
    const fresh = await call('/', { from: '127.200.0.1' });
    say(`a new, well-behaved visitor opens the portal -> ${fresh.status}`);
    check('new visitors are still served', fresh.status === 200);
  }],
  ['AC-12', 'R06, R04', 'Malformed request targets', async (s) => {
    for (const target of ['//', 'http://[', '//x:99999999/']) {
      const line = (await rawRequest(target)).split('\r\n')[0];
      say(`GET ${target} -> ${line}`);
      check('client mistake is answered with 4xx, not 500', / 4\d\d /.test(line));
    }
    const n = s.db().prepare("SELECT count(*) n FROM audit WHERE event='internal_error'").get().n;
    check(`no false internal_error rows in the audit log (${n})`, n === 0);
  }],
];

console.log(`SecureFin abuse cases | ${new Date().toISOString()} | Node ${process.version} on ${process.platform} | ${origin}${tls ? ' (TLS 1.3)' : ''}`);
const only = process.argv.slice(2);
for (const [id, risk, title, run] of cases) {
  if (only.length && !only.includes(id)) continue;
  current = { id, risk, title, ok: true }; summary.push(current);
  console.log(`\n${id}  ${title}  (${risk})`);
  const server = await boot();
  try { await run(server); } catch (e) { check('case crashed: ' + e.stack, false); }
  const err = server.log().trim(); if (err) say('server stderr: ' + err.split('\n').join('\n                   '));
  await server.stop();
}
console.log('\nSummary');
for (const c of summary) console.log(`  ${c.id}  ${c.ok ? 'PASS' : 'FAIL'}  ${c.risk.padEnd(9)} ${c.title}`);
console.log(`  ${summary.filter((c) => c.ok).length} of ${summary.length} cases passed; ${failures} failed checks`);
process.exitCode = failures ? 1 : 0;