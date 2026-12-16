const site = 'http://127.0.0.1:8080';

async function send(method, path, body, cookie = '') {
  const reply = await fetch(site + path, {
    method,
    headers: { Origin: site, 'Content-Type': 'application/json', Cookie: cookie },
    body: body && JSON.stringify(body),
  });
  return {
    status: reply.status,
    text: await reply.text(),
    cookie: (reply.headers.get('set-cookie') ?? '').split(';')[0],
  };
}

function result(attack, expected, actual) {
  console.log(`${actual === expected ? 'PASS' : 'FAIL'}  ${attack}  (expected ${expected}, got ${actual})`);
}

const alice = { email: 'alice@example.test', password: 'correct-horse-battery-staple' };
const bob = { email: 'bob@example.test', password: 'another-long-passphrase' };
await send('POST', '/register', alice);
await send('POST', '/register', bob);

console.log('\nAttack 1: SQL injection (R03)');
for (const email of ["' OR '1'='1", "alice@example.test' --", "a@b.test'; DROP TABLE accounts;--"]) {
  result(email, 401, (await send('POST', '/login', { email, password: 'x' })).status);
}

console.log('\nAttack 2: customer tries to become admin (R07)');
result('register with role admin', 400, (await send('POST', '/register', { email: 'eve@example.test', password: alice.password, role: 'admin' })).status);
const aliceLogin = await send('POST', '/login', alice);
const bobLogin = await send('POST', '/login', bob);
result('normal login works', 200, aliceLogin.status);
result('alice opens /admin', 403, (await send('GET', '/admin', undefined, aliceLogin.cookie)).status);
const bobId = JSON.parse((await send('GET', '/me', undefined, bobLogin.cookie)).text).accountId;
result("alice opens bob's account", 403, (await send('GET', '/accounts/' + bobId, undefined, aliceLogin.cookie)).status);

console.log('\nAttack 3: reuse a stolen session after logout (R02)');
await send('POST', '/logout', undefined, aliceLogin.cookie);
result('old cookie after logout', 401, (await send('GET', '/me', undefined, aliceLogin.cookie)).status);

console.log('\nAttack 4: password guessing (R01)');
let blockedAt = 0;
for (let i = 1; i <= 40 && !blockedAt; i += 1) {
  if ((await send('POST', '/login', { ...alice, password: 'guess' + i })).status === 429) blockedAt = i;
}
result('guessing gets blocked', true, blockedAt > 0);
console.log(`      blocked at guess ${blockedAt}`);

console.log('\nAttack 5: malformed address (R06)');
result('GET //', 400, (await send('GET', '//')).status);