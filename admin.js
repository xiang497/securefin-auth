import { openDatabase } from './storage.js';
import { authentication } from './auth.js';
import { keysFrom } from './security.js';
import { databasePath } from './server.js';

async function run() {
  const args = process.argv.slice(2);
  const auth = authentication(db, keys);
  if (args.length === 1 && args[0] === 'verify-audit') {
    const valid = auth.verifyAudit();
    console.log(valid ? 'Audit chain verified.' : 'Audit chain verification failed.');
    process.exitCode = valid ? 0 : 1;
    return;
  }
  if (args.length !== 2 || args[0] !== 'create' || process.stdin.isTTY) {
    throw new Error('Usage: node admin.js create EMAIL (passphrase on stdin) or node admin.js verify-audit');
  }

  process.stdin.setEncoding('utf8');
  let password = '';
  for await (const chunk of process.stdin) {
    password += chunk;
    if (Buffer.byteLength(password) > 1026) throw new Error('Passphrase is too long.');
  }
  if (!await auth.provisionAdmin({ email: args[1], password: password.replace(/\r?\n$/, '') })) {
    throw new Error('Account already exists.');
  }
  console.log('Administrator created.');
}

const keys = keysFrom(process.env.SECUREFIN_MASTER_KEY);
const db = openDatabase(databasePath());
try {
  await run();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  db.close();
}
