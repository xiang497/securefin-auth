import {
  argon2, createCipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { promisify } from 'node:util';

const derive = promisify(argon2);

export function keysFrom(master) {
  if (!/^[a-f0-9]{64}$/i.test(master ?? '')) {
    throw new Error('SECUREFIN_MASTER_KEY must be 64 hexadecimal characters.');
  }
  const deriveKey = (label) => hkdfSync(
    'sha256', Buffer.from(master, 'hex'), 'SecureFin/v1', label, 32,
  );
  return Object.fromEntries(
    ['password', 'lookup', 'email', 'session', 'audit'].map((label) => [label, deriveKey(label)]),
  );
}

export function mac(key, value) {
  return createHmac('sha256', key).update(value).digest('hex');
}

export function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

export function equalHex(left, right) {
  if (!/^[a-f0-9]{64}$/.test(left ?? '') || !/^[a-f0-9]{64}$/.test(right ?? '')) return false;
  return timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}

export async function passwordVerifier(password, salt, key) {
  const result = await derive('argon2id', {
    message: Buffer.from(mac(key, password), 'hex'),
    nonce: Buffer.from(salt, 'hex'),
    parallelism: 1, tagLength: 32, memory: 19456, passes: 2,
  });
  return result.toString('hex');
}

export function encryptEmail(email, account, key) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(account));
  const ciphertext = Buffer.concat([cipher.update(email, 'utf8'), cipher.final()]);
  return [nonce, cipher.getAuthTag(), ciphertext].map((part) => part.toString('hex')).join('.');
}

// ASVS 6.2.4: common passwords that meet the 15-character minimum.
// Built by tools/build-common-passwords.mjs.
const commonPasswords = new Set(
  readFileSync(new URL('./common-passwords.txt', import.meta.url), 'utf8')
    .split(/\r?\n/)
    .filter(Boolean),
);

export function credentials(body, registration = false) {
  if (!body || Array.isArray(body) || typeof body !== 'object') return null;
  if (Object.keys(body).length !== 2 ||
      typeof body.email !== 'string' || typeof body.password !== 'string') return null;

  const email = body.email.trim().toLowerCase();
  const password = body.password.normalize('NFC');
  if (email.length > 254 || !/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(email)) return null;
  if (!password || Buffer.byteLength(password) > 1024) return null;
  if (registration && (
    [...password].length < 15 || commonPasswords.has(password.toLowerCase()) ||
    password.toLowerCase() === email
  )) return null;

  return { email, password };
}
