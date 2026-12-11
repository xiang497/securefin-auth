import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { credentials } from './security.js';

const email = 'customer@example.test';

test('common-password list has at least 3,000 entries (ASVS 6.2.4)', () => {
  const lines = readFileSync(new URL('./common-passwords.txt', import.meta.url), 'utf8')
    .split(/\r?\n/).filter(Boolean);
  assert.ok(lines.length >= 3000, `only ${lines.length} entries`);
});

test('registration rejects listed passwords in any letter case (ASVS 6.2.4)', () => {
  assert.equal(credentials({ email, password: '1q2w3e4r5t6y7u8i' }, true), null);
  assert.equal(credentials({ email, password: 'QWERTYUIOP12345' }, true), null);
});

test('registration still accepts an unlisted 15+ character passphrase', () => {
  assert.ok(credentials({ email, password: 'A demonstration passphrase only' }, true));
});