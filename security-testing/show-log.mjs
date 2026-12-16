import { DatabaseSync } from 'node:sqlite';

const db = new DatabaseSync('data/securefin.sqlite', { readOnly: true });
console.table(db.prepare('SELECT id, event, account, ip FROM audit ORDER BY id DESC LIMIT 5').all());