import { DatabaseSync } from 'node:sqlite';

export function openDatabase(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY, lookup TEXT UNIQUE NOT NULL,
      email_cipher TEXT NOT NULL, salt TEXT NOT NULL, verifier TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS roles (
      account TEXT PRIMARY KEY REFERENCES accounts(id),
      role TEXT NOT NULL CHECK (role IN ('customer', 'admin'))
    ) STRICT;
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id),
      role TEXT NOT NULL, started INTEGER NOT NULL, seen INTEGER NOT NULL, mac TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS session_account ON sessions(account);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY, at TEXT NOT NULL, event TEXT NOT NULL, account TEXT, ip TEXT,
      previous TEXT NOT NULL, mac TEXT NOT NULL
    ) STRICT;
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
      BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
      BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
  `);
  return db;
}

export function transaction(db, operation) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = operation();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
