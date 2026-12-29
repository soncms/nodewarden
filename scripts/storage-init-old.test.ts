import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { StorageService } from '../src/services/storage';

test('outdated D1 schema is upgraded while preserving existing user data', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  sqlite.exec(`
    INSERT INTO users
      (id, email, master_password_hash, key, kdf_type, kdf_iterations, security_stamp, role, created_at, updated_at)
    VALUES
      ('synthetic-user', 'synthetic@example.test', 'synthetic-hash', 'encrypted-user-key', 0, 600000, 'stamp', 'admin', '2024-01-01', '2024-01-01');
    INSERT OR REPLACE INTO config (key, value) VALUES ('schema.version', 'outdated');
    DROP TABLE webauthn_challenges;
    DROP TABLE pending_blob_deletes;
  `);
  const { db } = createSqliteD1(sqlite);

  await new StorageService(db).initializeDatabase();

  const user = sqlite.prepare('SELECT email, master_password_hash, key FROM users WHERE id = ?').get('synthetic-user') as {
    email: string;
    master_password_hash: string;
    key: string;
  };
  assert.deepEqual({ ...user }, {
    email: 'synthetic@example.test',
    master_password_hash: 'synthetic-hash',
    key: 'encrypted-user-key',
  });
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'table' AND name = 'webauthn_challenges'").get().count, 1);
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS count FROM pending_blob_deletes').get().count, 0);
  assert.notEqual(sqlite.prepare("SELECT value FROM config WHERE key = 'schema.version'").get().value, 'outdated');
});
