import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes, randomUUID } from 'node:crypto';
import { credentials, digest, encryptEmail, equalHex, mac, passwordVerifier } from './security.js';
import { transaction } from './storage.js';

const idleMs = 15 * 60_000;
const absoluteMs = 8 * 60 * 60_000;

// ASVS 16.2.1: the client IP of the request being handled, recorded in every audit row.
export const requestSource = new AsyncLocalStorage();

export function authentication(db, keys, now = Date.now) {
  const dummySalt = randomBytes(16).toString('hex');
  const findAccount = db.prepare('SELECT id, salt, verifier FROM accounts WHERE lookup = ?');
  const getRole = db.prepare('SELECT role FROM roles WHERE account = ?');
  const getSession = db.prepare('SELECT * FROM sessions WHERE token_hash = ?');
  const removeSession = db.prepare('DELETE FROM sessions WHERE token_hash = ?');
  const lastAudit = db.prepare('SELECT id, mac FROM audit ORDER BY id DESC LIMIT 1');
  const auditRows = db.prepare('SELECT * FROM audit ORDER BY id');
  const addAudit = db.prepare('INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)');

  function auditMac(id, at, event, account, ip, previous) {
    return mac(keys.audit, JSON.stringify([id, at, event, account, ip, previous]));
  }

  function audit(event, account = null) {
    const last = lastAudit.get();
    const id = (last?.id ?? 0) + 1;
    const previous = last?.mac ?? 'genesis';
    const at = new Date(now()).toISOString();
    const ip = requestSource.getStore() ?? null;
    addAudit.run(id, at, event, account, ip, previous, auditMac(id, at, event, account, ip, previous));
  }

  function verifyAudit() {
    let previous = 'genesis';
    let id = 0;
    for (const row of auditRows.iterate()) {
      id += 1;
      if (row.id !== id || row.previous !== previous ||
          !equalHex(row.mac, auditMac(id, row.at, row.event, row.account, row.ip, previous))) return false;
      previous = row.mac;
    }
    return true;
  }

  function lookup(email) {
    return mac(keys.lookup, email);
  }

  async function createAccount({ email, password }, role) {
    const id = randomUUID();
    const salt = randomBytes(16).toString('hex');
    const verifier = await passwordVerifier(password, salt, keys.password);
    const encrypted = encryptEmail(email, id, keys.email);
    return transaction(db, () => {
      const inserted = db.prepare(
        'INSERT INTO accounts VALUES (?, ?, ?, ?, ?) ON CONFLICT(lookup) DO NOTHING',
      ).run(id, lookup(email), encrypted, salt, verifier);
      if (inserted.changes === 0) {
        audit('registration_duplicate');
        return false;
      }
      db.prepare('INSERT INTO roles VALUES (?, ?)').run(id, role);
      audit(role === 'admin' ? 'admin_provisioned' : 'customer_registered', id);
      return true;
    });
  }

  function sessionMac(row) {
    return mac(keys.session, JSON.stringify([
      row.token_hash, row.account, row.role, row.started, row.seen,
    ]));
  }

  async function login({ email, password }, previousToken) {
    const account = findAccount.get(lookup(email));
    const verifier = await passwordVerifier(password, account?.salt ?? dummySalt, keys.password);
    return transaction(db, () => {
      if (!account || !equalHex(verifier, account.verifier)) {
        audit('login_failure');
        return null;
      }
      const role = getRole.get(account.id);
      if (!role) {
        audit('login_failure');
        return null;
      }
      const token = randomBytes(32).toString('hex');
      const at = now();
      const row = {
        token_hash: digest(token), account: account.id, role: role.role, started: at, seen: at,
      };
      if (previousToken) removeSession.run(digest(previousToken));
      db.prepare('DELETE FROM sessions WHERE started <= ? OR seen <= ?').run(at - absoluteMs, at - idleMs);
      db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?)').run(
        row.token_hash, row.account, row.role, row.started, row.seen, sessionMac(row),
      );
      audit('login_success', account.id);
      return token;
    });
  }

  function authorize(token, roles, target, logout = false) {
    return transaction(db, () => {
      const row = token ? getSession.get(digest(token)) : null;
      const at = now();
      if (!row) {
        audit('access_no_session');
        return { status: 401 };
      }
      const validMac = equalHex(row.mac, sessionMac(row));
      const role = getRole.get(row.account)?.role;
      if (!validMac || role !== row.role || at - row.started >= absoluteMs ||
          at - row.seen >= idleMs || row.started > row.seen || row.seen > at) {
        removeSession.run(row.token_hash);
        audit('session_invalid', validMac ? row.account : null);
        return { status: 401 };
      }
      if (!roles.includes(role) || (target && target !== row.account)) {
        audit('access_denied', row.account);
        return { status: 403 };
      }
      if (logout) {
        removeSession.run(row.token_hash);
        audit('logout', row.account);
        return { status: 204 };
      }
      row.seen = at;
      db.prepare('UPDATE sessions SET seen = ?, mac = ? WHERE token_hash = ?')
        .run(row.seen, sessionMac(row), row.token_hash);
      audit('access_allowed', row.account);
      return { status: 200, accountId: row.account, role };
    });
  }

  return {
    audit: (event) => transaction(db, () => audit(event)),
    verifyAudit,
    register: (body) => createAccount(body, 'customer'),
    provisionAdmin: (body) => {
      const account = credentials(body, true);
      if (!account) throw new Error('Provide a valid e-mail and a passphrase of at least 15 characters.');
      return createAccount(account, 'admin');
    },
    login,
    authorize,
  };
}
