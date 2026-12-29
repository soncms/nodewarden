import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { StorageService } from '../src/services/storage';

test('fresh D1 database initializes its schema in one bootstrap batch', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db, batchCalls } = createSqliteD1(sqlite);

  await new StorageService(db).initializeDatabase();

  const schemaVersion = sqlite.prepare("SELECT value FROM config WHERE key = 'schema.version'").get() as { value: string };
  assert.match(schemaVersion.value, /^\d{4}-\d{2}-\d{2}-/);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'table' AND name = 'users'").get().count, 1);
  assert.equal(batchCalls(), 1);
});
