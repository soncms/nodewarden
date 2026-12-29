import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test, { type TestContext } from 'node:test';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createSqliteD1 } from './helpers/sqlite-d1';

const migration = readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8');
const expiryPaths = [
  ['auth_requests', 'creation_date', 'idx_auth_requests_prune'],
  ['trusted_two_factor_device_tokens', 'expires_at', 'idx_trusted_device_tokens_expiry'],
  ['refresh_tokens', 'expires_at', 'idx_refresh_tokens_expiry'],
  ['used_attachment_download_tokens', 'expires_at', 'idx_attachment_download_tokens_expiry'],
] as const;
function createDatabase(t: TestContext) {
  const sql = new DatabaseSync(':memory:');
  t.after(() => sql.close());
  return sql;
}
function migratedDatabase(t: TestContext) {
  const sql = createDatabase(t);
  sql.exec(migration);
  sql.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
            VALUES ('owner','test@example.test','fake','test-key',0,600000,'test-stamp','2026-01-01','2026-01-01')`);
  return { sql, storage: new StorageService(createSqliteD1(sql).db) };
}
test('migration and runtime schema have equivalent columns and indexes; expiration cleanup is an indexed range', async (t) => {
  const runtime = createDatabase(t);
  await ensureStorageSchema(createSqliteD1(runtime).db);
  const fresh = createDatabase(t);
  fresh.exec(migration);
  const layout = (sql: DatabaseSync) => sql.prepare(`
    SELECT m.name, p.name AS col, p.type, p."notnull", p.dflt_value, p.pk
    FROM sqlite_master AS m, pragma_table_info(m.name) AS p
    WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
    ORDER BY m.name, p.name`).all();
  assert.deepEqual(layout(fresh), layout(runtime));
  const indexes = (sql: DatabaseSync) => sql.prepare(`
    SELECT m.tbl_name, m.name, i.seqno, i.name AS col
    FROM sqlite_master AS m, pragma_index_info(m.name) AS i
    WHERE m.type = 'index' AND m.name NOT LIKE 'sqlite_%'
    ORDER BY m.tbl_name,m.name,i.seqno`).all();
  assert.deepEqual(indexes(fresh), indexes(runtime));
  for (const sql of [fresh, runtime]) {
    for (const [table, column, index] of expiryPaths) {
      const plan = sql.prepare(`EXPLAIN QUERY PLAN DELETE FROM ${table} WHERE ${column} < ?`).all(0);
      assert.ok(plan.some((r) => String(r.detail).includes(`INDEX ${index} (`)), JSON.stringify(plan));
    }
  }
});
test('attachment mutation only touches revision metadata on an existing cipher', async (t) => {
  const { sql, storage } = migratedDatabase(t);
  const data = '{ "unknown_vault_field" : "preserve-byte-for-byte" }';
  sql.prepare(`INSERT INTO ciphers(id,user_id,type,name,data,created_at,updated_at) VALUES('cipher','owner',1,'newest',?,'2026-01-01','2026-01-01')`).run(data);
  const touched = await storage.updateCipherRevisionDate('cipher');
  assert.equal(touched?.userId, 'owner');
  assert.equal(await storage.getRevisionDate('owner'), touched?.revisionDate);
  const cipher = sql.prepare('SELECT name, data, updated_at FROM ciphers WHERE id=?').get('cipher')!;
  assert.equal(cipher.name, 'newest');
  assert.equal(cipher.data, data);
  assert.notEqual(cipher.updated_at, '2026-01-01');
  sql.exec("DELETE FROM ciphers WHERE id='cipher'");
  assert.equal(await storage.updateCipherRevisionDate('cipher'), null);
  assert.equal(sql.prepare('SELECT count(*) AS n FROM ciphers').get()?.n, 0);
});
test('owner metadata edits preserve the authoritative Send access count', async (t) => {
  const { sql, storage } = migratedDatabase(t);
  sql.exec(`INSERT INTO sends(id,user_id,type,name,data,key,max_access_count,created_at,updated_at,deletion_date)
            VALUES('send','owner',0,'old','{}','test',1,'2026-01-01','2026-01-01','2099-01-01')`);
  const editing = (await storage.getSendForUser('send', 'owner'))!;
  assert.equal(await storage.incrementSendAccessCount('send'), true);
  editing.name = 'new name';
  await storage.saveSend(editing);
  const saved = await storage.getSendForUser('send', 'owner');
  assert.equal(saved?.name, editing.name);
  assert.equal(saved?.accessCount, 1);
  assert.equal(await storage.incrementSendAccessCount('send'), false);
});

test('bulk untrust scopes both keys and tokens and keeps each statement within 100 D1 variables', async (t) => {
  const { sql } = migratedDatabase(t);
  const { handleUntrustDevices } = await import('../src/handlers/devices');
  const { db, batchCalls } = createSqliteD1(sql);
  const origPrepare = db.prepare.bind(db);
  let maxBindCount = 0;
  db.prepare = (query) => {
    const stmt = origPrepare(query);
    const bind = stmt.bind.bind(stmt);
    stmt.bind = (...values) => {
      maxBindCount = Math.max(maxBindCount, values.length);
      assert.ok(values.length <= 100);
      return bind(...values);
    };
    return stmt;
  };
  sql.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
            VALUES ('other','other@example.test','fake','test-key',0,600000,'test-stamp','2026-01-01','2026-01-01')`);
  const device = sql.prepare(`INSERT INTO devices(user_id,device_identifier,name,type,encrypted_user_key,created_at,updated_at)
                              VALUES(?,?,'test',1,'keep','2026-01-01','2026-01-01')`);
  const token = sql.prepare('INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at) VALUES (?,?,?,9999999999999)');
  const ids = Array.from({ length: 205 }, (_, i) => 'device-' + i);
  for (const id of ids) {
    device.run('owner',id);
    token.run('owner-'+id,'owner',id);
  }
  device.run('other', ids[0]);
  token.run('other-token','other',ids[0]);
  const storage = new StorageService(db);
  assert.equal(await storage.isKnownDeviceByEmail('TEST@example.test', ids[204]), true);
  assert.equal(await storage.isKnownDeviceByEmail('other@example.test', ids[204]), false);
  const response = await handleUntrustDevices(new Request('https://nodewarden.example/api/devices/untrust', {
    method: 'POST', body: JSON.stringify({devices: [...ids, ids[0], '']}),
  }), { DB: db } as import('../src/types').Env, 'owner');
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { success: true, removed: ids.length });
  assert.equal(batchCalls(), 1);
  assert.equal(maxBindCount, 100);
  assert.deepEqual(sql.prepare('SELECT user_id AS id FROM devices WHERE encrypted_user_key IS NOT NULL').all().map((r) => r.id), ['other']);
  assert.deepEqual(sql.prepare('SELECT token FROM trusted_two_factor_device_tokens').all().map((r) => r.token), ['other-token']);
});
