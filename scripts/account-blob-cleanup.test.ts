import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test, { type TestContext } from 'node:test';
import type { Env } from '../src/types';
import { handleAdminDeleteUser } from '../src/handlers/admin';
import { drainAccountBlobDeletes, queueOrphanedUpload } from '../src/services/account-blob-cleanup';
import { buildBackupArchive } from '../src/services/backup-archive';
import { importRemoteBackupArchiveBytes } from '../src/services/backup-import';
import { withExclusiveRestore } from '../src/services/backup-restore-gate';
import { StorageService } from '../src/services/storage';
import { createSqliteD1 } from './helpers/sqlite-d1';

async function fixture(t: TestContext, backend = 'ATTACHMENTS') {
  const sql = new DatabaseSync(':memory:');
  t.after(() => sql.close());
  const { db } = createSqliteD1(sql);
  const storage = new StorageService(db);
  await storage.initializeDatabase();
  sql.exec(`INSERT INTO users(id,email,role,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at) VALUES
    ('admin','a@example.test','admin','proof','k',0,1,'stamp','d','d'),
    ('target','b@example.test','user','test','k',0,1,'s','d','d');
    INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES ('c','target',1,'{}','d','d'),('other','admin',1,'{}','d','d');
    INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('a','c','file',3,'3 B'),('b','c','file',3,'3 B');
    INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES ('s','target',1,'file','{"id":"f"}','k','d','d','2099-01-01');
    INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES ('token','target',9999999999999);`);
  const actor = (await storage.getUserById('admin'))!;
  const files = new Set(['c/a', 'c/b', 'sends/s/f']);
  const failed = new Set<string>();
  const calls: string[] = [];
  const bucket = {
    delete: async (key: string) => {
      calls.push(key);
      if (failed.has(key)) throw new Error('storage unavailable');
      files.delete(key);
    },
    put: async (key: string) => { files.add(key); },
  };
  const env = { DB: db, [backend]: bucket } as unknown as Env;
  const remove = () => handleAdminDeleteUser(new Request('https://vault.example/api/admin/users/target', {
    method: 'DELETE', body: JSON.stringify({ masterPasswordHash: 'proof' }),
  }), env, actor, 'target');
  const count = (table: string) => sql.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get()!.n;
  return { db, sql, env, storage, files, failed, calls, remove, count };
}

test('D1 rejection rolls back file jobs and preserves the account, session and files', async t => {
  const f = await fixture(t);
  f.sql.exec("CREATE TRIGGER reject_delete BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'D1 failure'); END");
  await assert.rejects(f.remove, /D1 failure/);
  assert.equal(f.count('pending_blob_deletes'), 0);
  assert.deepEqual([f.count('users'), f.count('attachments'), f.count('sends'), f.count('refresh_tokens')], [2, 2, 1, 1]);
  assert.deepEqual(f.calls, []);
});

for (const backend of ['ATTACHMENTS', 'ATTACHMENTS_KV']) {
  test(`${backend} failure queues only failed files and retry completes without touching other users`, async t => {
    const f = await fixture(t, backend);
    f.failed.add('c/b');
    f.failed.add('sends/s/f');
    const response = await f.remove();
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), { deleted: true, cleanupPending: true });
    assert.equal(await f.storage.getUserById('target'), null);
    assert.equal(f.count('refresh_tokens'), 0);
    assert.equal(f.count('pending_blob_deletes'), 2);
    assert.deepEqual(f.files, f.failed);
    assert.ok(f.sql.prepare("SELECT 1 FROM ciphers WHERE id='other'").get());
    f.failed.clear();
    assert.equal(await drainAccountBlobDeletes(f.env), true);
    assert.equal(f.files.size, 0);
    assert.equal(f.count('pending_blob_deletes'), 0);
    assert.equal(f.calls.filter(key => key === 'c/a').length, 1);
  });
}

test('large batches make progress past failed jobs and survive a lost D1 acknowledgement', async t => {
  const f = await fixture(t);
  for (let i = 0; i < 65; i++) {
    f.sql.prepare("INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES (?,'c','file',3,'3 B')").run(`file-${i}`);
    f.files.add(`c/file-${i}`);
  }
  f.sql.exec("CREATE TRIGGER reject_ack BEFORE DELETE ON pending_blob_deletes BEGIN SELECT RAISE(ABORT,'lost acknowledgement'); END");
  assert.equal((await f.remove()).status, 202);
  assert.equal(f.count('pending_blob_deletes'), 68);
  assert.ok(f.files.size > 0 && f.files.size < 68);
  f.sql.exec('DROP TRIGGER reject_ack');
  f.failed.add('sends/s/f');
  for (let i = 0; i < 3; i++) assert.equal(await drainAccountBlobDeletes(f.env), false);
  assert.deepEqual(f.files, f.failed);
  assert.equal(f.count('pending_blob_deletes'), 1);
  f.failed.clear();
  assert.equal(await drainAccountBlobDeletes(f.env), true);
  assert.equal(f.files.size, 0);
});

test('restore excludes deletion and retries cannot remove restored attachment bytes', async t => {
  const f = await fixture(t);
  const archive = await buildBackupArchive(f.env);
  await withExclusiveRestore(f.db, async () => {
    assert.equal((await f.remove()).status, 409);
    assert.equal(f.count('pending_blob_deletes'), 0);
  });
  f.failed.add('c/a');
  assert.equal((await f.remove()).status, 202);
  f.failed.clear();
  await importRemoteBackupArchiveBytes(archive.bytes, f.env, 'admin', true, {
    loadAttachment: async () => {
      assert.equal(await drainAccountBlobDeletes(f.env), false);
      return Uint8Array.of(1, 2, 3);
    },
  });
  assert.equal(await drainAccountBlobDeletes(f.env), true);
  assert.deepEqual(f.files, new Set(['c/a', 'c/b']));
  assert.equal(f.calls.filter(key => key === 'c/a').length, 1);
});

test('late uploads are requeued, live reservations and other storage backends stay intact', async t => {
  const f = await fixture(t);
  assert.equal(await queueOrphanedUpload(f.env, 'attachment', 'c', 'a'), false);
  assert.equal(await queueOrphanedUpload(f.env, 'send', 's', 'f'), false);
  assert.equal((await f.remove()).status, 204);
  f.files.add('c/a');
  f.files.add('sends/s/f');
  assert.equal(await queueOrphanedUpload(f.env, 'attachment', 'c', 'a'), true);
  assert.equal(await queueOrphanedUpload(f.env, 'send', 's', 'f'), true);
  await drainAccountBlobDeletes({ DB: f.db, ATTACHMENTS_KV: f.env.ATTACHMENTS } as unknown as Env);
  assert.equal(f.files.size, 2);
  assert.equal(await drainAccountBlobDeletes(f.env), true);
  assert.equal(f.files.size, 0);
});
