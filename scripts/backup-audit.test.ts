import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import type { Env } from '../src/types';
import { createBackupDestinationRecord } from '../shared/backup-schema';
import { buildBackupArchive, parseBackupArchive, validateBackupPayloadContents } from '../src/services/backup-archive';
import { createAttachmentReader, MAX_RESTORE_PREFETCH_BYTES } from '../src/services/backup-attachment-prefetch';
import { downloadRemoteBackupFile, pruneRemoteBackupArchives } from '../src/services/backup-uploader';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { createSqliteD1 } from './helpers/sqlite-d1';

test('retention considers only generated backup names, not arbitrary ZIPs', async (ctx) => {
  const destination = createBackupDestinationRecord('webdav', 1);
  destination.destination = { baseUrl: 'https://backups.example', remotePath: '', username: 'test', password: 'test' };
  const latest = 'nodewarden_backup_20260601_120000_12abc.zip';
  const legacy = 'nodewarden_backup_20260501_120000.zip';
  const listing = [latest, legacy, 'photos.zip', 'nodewarden_backup_before_upgrade.zip'];
  const deleted: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(init.redirect, 'manual');
    if (init.method === 'PROPFIND') {
      return new Response('<d:multistatus>' + listing.map((name) =>
        '<d:response><d:href>/' + name + '</d:href></d:response>').join('') + '</d:multistatus>', { status: 207 });
    }
    assert.equal(init.method, 'DELETE');
    deleted.push(new URL(url).pathname.slice(1));
    return new Response(null, { status: 204 });
  });
  assert.equal(await pruneRemoteBackupArchives(destination, 1, latest), 1);
  assert.deepEqual(deleted, [legacy]);
});

test('remote backup downloads reject a redirect rather than replaying credentials', async (ctx) => {
  const destination = createBackupDestinationRecord('webdav', 1);
  destination.destination = { baseUrl: 'https://backups.example', remotePath: '', username: 'test', password: 'test' };
  const request = ctx.mock.method(globalThis, 'fetch', async (_url: string, init: RequestInit) => {
    assert.equal(init.redirect, 'manual');
    return new Response(null, { status: 307, headers: { Location: 'https://elsewhere.example/' } });
  });
  await assert.rejects(() => downloadRemoteBackupFile(destination, 'backup.zip'), /307/);
  assert.equal(request.mock.callCount(), 1);
});

test('bounded sequential prefetch reads small blobs together and large blobs alone', async () => {
  const batches: string[][] = [];
  const singles: string[] = [];
  const reader = createAttachmentReader(async (names) => {
    batches.push(names);
    return new Map(names.filter((n) => n !== 'missing').map((n) => [n, Uint8Array.of(2)]));
  }, async (name) => {
    singles.push(name);
    return Uint8Array.of(1);
  });
  reader.prepare([
    { blobName: 'a', sizeBytes: 12 }, { blobName: 'missing', sizeBytes: 13 },
    { blobName: 'b', sizeBytes: MAX_RESTORE_PREFETCH_BYTES },
    { blobName: 'c', sizeBytes: 14 }, { blobName: 'd', sizeBytes: 15 },
  ]);
  assert.deepEqual(await reader.loadAttachment('a'), Uint8Array.of(2));
  assert.equal(await reader.loadAttachment('missing'), null);
  assert.deepEqual(await reader.loadAttachment('b'), Uint8Array.of(1));
  assert.deepEqual(await reader.loadAttachment('c'), Uint8Array.of(2));
  assert.deepEqual(await reader.loadAttachment('d'), Uint8Array.of(2));
  // A consumed blob must no longer be retained in the look-ahead window.
  assert.deepEqual(await reader.loadAttachment('a'), Uint8Array.of(1));
  assert.deepEqual(batches, [['a', 'missing'], ['c', 'd']]);
  assert.deepEqual(singles, ['b', 'a']);
});

test('prefetch failure retries singly without repeatedly fetching the same window', async () => {
  let batches = 0;
  const singles: string[] = [];
  const reader = createAttachmentReader(async () => { batches++; throw Error('oversize'); },
    async (name) => { singles.push(name); return null; });
  reader.prepare(['a', 'b', 'c'].map((blobName) => ({ blobName, sizeBytes: 1 })));
  for (const name of ['a', 'b', 'c']) assert.equal(await reader.loadAttachment(name), null);
  assert.equal(batches, 1);
  assert.deepEqual(singles, ['a', 'b', 'c']);
});

test('metadata-only export uses one D1 batch, skips attachment rows, and produces a usable archive', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db, batchCalls } = createSqliteD1(sqlite);
  await ensureStorageSchema(db);
  sqlite.exec("INSERT INTO config(key,value) VALUES ('registered','true'),('backup.runner.lock.v1','test')");
  const before = batchCalls();
  const env = { DB: db } as Env;
  const prepare = ctx.mock.method(db, 'prepare');
  const archive = await buildBackupArchive(env, new Date(0), { includeAttachments: false });
  assert.equal(batchCalls() - before, 1);
  assert.equal(prepare.mock.calls.length, 7);
  assert.ok(!prepare.mock.calls.some((call) => /FROM attachments/i.test(call.arguments[0])));
  const { payload, files } = parseBackupArchive(archive.bytes);
  validateBackupPayloadContents(payload, files);
  assert.deepEqual(payload.db.attachments, []);
  assert.ok(payload.db.config.some((row) => row.key === 'registered'));
  assert.ok(!payload.db.config.some((row) => row.key === 'backup.runner.lock.v1'));
  assert.deepEqual(payload.manifest.tableCounts, archive.manifest.tableCounts);
  payload.db.users = [{ id: 'a', email: 'a@example.test' }, { id: 'b', email: 'b@example.test' }];
  payload.db.folders = [{ id: 'f', user_id: 'a' }];
  payload.db.ciphers = [{ id: 'c', user_id: 'b', folder_id: 'f' }];
  assert.throws(() => validateBackupPayloadContents(payload, files), /another user/);
});

test('local and remote imports share a gate and the final swap preserves it until completion', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  await ensureStorageSchema(db);
  const env = { DB: db } as Env;
  const archive = await buildBackupArchive(env, new Date(0), { includeAttachments: false });
  const { importBackupArchiveBytes, importRemoteBackupArchiveBytes } = await import('../src/services/backup-import');
  let observed = false;
  await importBackupArchiveBytes(archive.bytes, env, 'actor', false, async ({ step }) => {
    if (step !== 'local_complete') return;
    observed = true;
    // The staging tables have already been dropped; cleanup/reporting is still
    // in progress. Do not let a second caller enter yet.
    await assert.rejects(() => importRemoteBackupArchiveBytes(archive.bytes, env, 'other', true,
      { loadAttachment: async () => null }), /restore gate/);
    const during = await buildBackupArchive(env, new Date(0), { includeAttachments: false });
    assert.ok(!parseBackupArchive(during.bytes).payload.db.config.some((r) => r.key === 'backup.restore.active.v1'));
  });
  assert.ok(observed);
  await importRemoteBackupArchiveBytes(archive.bytes, env, 'actor', true, { loadAttachment: async () => null });
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM config WHERE key='backup.restore.active.v1'").get()!.n, 0);
});

test('changed live bytes abort replacement before DB commit; matching live bytes are reused', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  await ensureStorageSchema(db);
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES ('u','example@fixture.test','synthetic','synthetic',0,1,'s','d','d');
    INSERT INTO ciphers (id,user_id,type,data,created_at,updated_at) VALUES ('c','u',1,'{}','d','d');
    INSERT INTO attachments (id,cipher_id,file_name,size,size_name) VALUES ('a','c','attachment',2,'2 B');`);
  let puts = 0, deletes = 0;
  const env = { DB: db, ATTACHMENTS: {
    get: async () => ({ body: new Response(Uint8Array.of(3, 4)).body, size: 2 }),
    put: async () => { puts++; },
    delete: async () => { deletes++; },
  } } as unknown as Env;
  const archive = await buildBackupArchive(env, new Date(0));
  const { importBackupArchiveBytes, importRemoteBackupArchiveBytes } = await import('../src/services/backup-import');
  const { unzipSync, zipSync } = await import('fflate');
  const files = unzipSync(archive.bytes);
  const withBytes = (bytes: Uint8Array) => zipSync({ ...files, 'attachments/c/a.bin': bytes });
  sqlite.exec("UPDATE ciphers SET data='current';");
  await assert.rejects(() => importBackupArchiveBytes(withBytes(Uint8Array.of(3, 5)), env, 'u', true), /existing attachment/);
  assert.equal(sqlite.prepare("SELECT data FROM ciphers WHERE id='c'").get()!.data, 'current');
  await assert.rejects(() => importRemoteBackupArchiveBytes(archive.bytes, env, 'u', true,
    { loadAttachment: async () => null }), /skipped an existing attachment/);
  assert.equal(sqlite.prepare("SELECT data FROM ciphers WHERE id='c'").get()!.data, 'current');
  const result = await importBackupArchiveBytes(withBytes(Uint8Array.of(3, 4)), env, 'u', true);
  assert.equal(result.result.imported.attachmentFiles, 1);
  assert.equal(sqlite.prepare("SELECT data FROM ciphers WHERE id='c'").get()!.data, '{}');
  assert.deepEqual([puts, deletes], [0, 0]);
});

test('a fresh-only import cannot wipe a new vault row created during staging', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  await ensureStorageSchema(db);
  const env = { DB: db } as Env;
  const archive = await buildBackupArchive(env, new Date(0), { includeAttachments: false });
  const { importBackupArchiveBytes } = await import('../src/services/backup-import');
  await assert.rejects(() => importBackupArchiveBytes(archive.bytes, env, 'actor', false, async ({ step }) => {
    if (step !== 'local_finalize') return;
    sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
      VALUES ('u','u@fixture.test','synthetic','synthetic',0,1,'s','d','d');
      INSERT INTO folders(id,user_id,name,created_at,updated_at) VALUES ('f','u','live folder','d','d');`);
  }), /UNIQUE|fresh instance/i);
  assert.ok(sqlite.prepare("SELECT id FROM folders WHERE id='f'").get());
});
