import { randomBytes } from 'node:crypto';
import { createApp } from '../server.js';
import { keysFrom } from '../security.js';
import { openDatabase } from '../storage.js';

const start = Date.now();
const fastClock = () => start + (Date.now() - start) * 100000;

const server = createApp({
  db: openDatabase(':memory:'),
  keys: keysFrom(randomBytes(32).toString('hex')),
  origin: 'http://127.0.0.1:8081',
  tls: null,
  now: fastClock,
});

server.listen(8081, '127.0.0.1', () => console.log('Scan http://127.0.0.1:8081'));