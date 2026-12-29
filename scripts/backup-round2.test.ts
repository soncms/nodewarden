import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { unzipSync, zipSync } from 'fflate';
import type { Env } from '../src/types';
import { createBackupDestinationRecord, type BackupDestinationType } from '../shared/backup-schema';
import { createRemoteBackupTransferSession, pruneRemoteBackupArchives } from '../src/services/backup-uploader';
import { BackupTransferRunner } from '../src/durable/backup-transfer-runner';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { StorageService } from '../src/services/storage';
import { ensureStorageSchema } from '../src/services/storage-schema';
import { saveBackupSettings, loadBackupSettings, redactBackupSettingsSecrets } from '../src/services/backup-config';
import { buildBackupArchive, parseBackupArchive } from '../src/services/backup-archive';
import { importRemoteBackupArchiveBytes } from '../src/services/backup-import';

function dest(type: BackupDestinationType) {
  const d = createBackupDestinationRecord(type, 1);
  d.destination = type === 'webdav'
    ? { baseUrl: 'https://dav.example/root', remotePath: 'backups', username: 'fixture', password: 'fixture-password' }
    : { endpoint: 'https://objects.example', bucket: 'bucket', addressingStyle: 'path-style', region: 'auto',
      accessKeyId: 'fixture', secretAccessKey: 'fixture-secret', rootPath: 'backups' };
  return d;
}
function state() {
  const map = new Map<string, unknown>();
  return { map, storage: { get: (k: string) => map.get(k), put: (k: string, v: unknown) => map.set(k,v), delete: (k: string) => map.delete(k) } };
}
const post = (route: string, data?: unknown) => new Request('https://runner/internal/' + route,
  { method: 'POST', body: data ? JSON.stringify(data) : undefined });
function chunks(data: number[][], headers?: HeadersInit) {
  return new Response(new ReadableStream({ start(c) { for (const d of data) c.enqueue(Uint8Array.from(d)); c.close(); } }), { headers });
}

for (const type of ['webdav','s3'] as const) {
  test(type + ': verify exact bytes across chunks; bound both reported and actual sizes', async (ctx) => {
    const session = createRemoteBackupTransferSession(dest(type));
    let reply = () => chunks([[2],[4,7]]);
    ctx.mock.method(globalThis, 'fetch', async (_u: string, init: RequestInit) => {
      assert.equal(init.method, 'GET'); assert.equal(init.redirect, 'manual'); return reply();
    });
    await session.verifyFile('demo.zip', Uint8Array.of(2,4,7));
    assert.deepEqual((await session.download('demo.zip', 3)).bytes, Uint8Array.of(2,4,7));
    await assert.rejects(() => session.verifyFile('demo.zip', Uint8Array.of(2,3,7)), /verification/);
    await assert.rejects(() => session.verifyFile('demo.zip', Uint8Array.of(2,4,7,8)), /verification/);
    reply = () => chunks([[1],[2,3]], { 'content-length': '1' });
    await assert.rejects(() => session.download('demo.zip', 2), /limit/);
    reply = () => chunks([[]], { 'content-length': '100' });
    await assert.rejects(() => session.download('demo.zip', 2), /limit/);
  });
  test(type + ': persisted provider settings redact secrets, and archives export portable settings only', async (ctx) => {
    const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
    const { db } = createSqliteD1(sqlite); await ensureStorageSchema(db);
    const env = { DB: db, JWT_SECRET: 'non-production-fixture-key' } as Env;
    const storage = new StorageService(db); const d = dest(type);
    await saveBackupSettings(storage, env, { destinations: [d] });
    const secret = type === 's3' ? 'fixture-secret' : 'fixture-password';
    const stored = (await storage.getConfigValue('backup.settings.v1'))!;
    assert.ok(!stored.includes(secret));
    const settings = await loadBackupSettings(storage, env);
    assert.ok(JSON.stringify(settings).includes(secret));
    assert.ok(!JSON.stringify(redactBackupSettingsSecrets(settings)).includes(secret));
    const archive = await buildBackupArchive(env, new Date(0), { includeAttachments:false });
    const serialized = String(parseBackupArchive(archive.bytes).payload.db.config.find(r=>r.key==='backup.settings.v1')?.value);
    assert.ok(!serialized.includes(secret)); assert.ok(!serialized.includes(JSON.parse(stored).runtime.ciphertext));
    assert.equal(JSON.parse(serialized).portable.ciphertext, JSON.parse(stored).portable.ciphertext);
  });
}

test('WebDAV requests canonical collections directly and never follows collection redirects', async ctx => {
  const session = createRemoteBackupTransferSession(dest('webdav'));
  const calls: string[] = [];
  let redirect = false;
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(init.redirect, 'manual');
    const path = new URL(url).pathname;
    calls.push(`${init.method} ${path}`);
    if (redirect) return new Response(null, { status: 307, headers: { Location: 'https://other.example/' } });
    if (init.method === 'PUT') return new Response(null, { status: 201 });
    if (!path.endsWith('/')) return new Response(null, { status: 301, headers: { Location: path + '/' } });
    return init.method === 'MKCOL' ? new Response(null, { status: 405 }) : new Response('<multistatus/>', { status: 207 });
  });
  await session.putFile('foo bar/a', Uint8Array.of(1));
  await session.list('foo bar');
  assert.deepEqual(calls, ['MKCOL /root/backups/', 'MKCOL /root/backups/foo%20bar/',
    'PUT /root/backups/foo%20bar/a', 'PROPFIND /root/backups/foo%20bar/']);
  redirect = true;
  await assert.rejects(() => session.list(''), /307/);
  await assert.rejects(() => session.putFile('new/a', Uint8Array.of(1)), /307/);
  assert.equal(calls.length, 6);
});

test('retention keeps the verified upload on duplicate and stale WebDAV listings; excludes foreign hrefs', async ctx => {
  const newest = 'nodewarden_backup_20261202_120000.zip', old = 'nodewarden_backup_20261201_120000.zip';
  let names = ['/root/backups/'+newest,'/root/backups/'+newest,'/root/backups/'+old,
    'https://another.example/root/backups/nodewarden_backup_20261101_120000.zip','/backups/nodewarden_backup_20261001_120000.zip'];
  const deleted: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (u: string, init: RequestInit) => {
    if (init.method === 'PROPFIND') return new Response('<multistatus>'+names.map(name=>'<response><href>'+name+'</href></response>').join('')+'</multistatus>', {status:207});
    assert.equal(init.method,'DELETE'); deleted.push(new URL(u).pathname); return new Response(null,{status:204});
  });
  await assert.rejects(() => pruneRemoteBackupArchives(dest('webdav'), 0, newest), /retention/);
  assert.equal(await pruneRemoteBackupArchives(dest('webdav'),1,newest),1);
  names = ['/root/backups/'+old,'/root/backups/nodewarden_backup_20260901_120000.zip'];
  assert.equal(await pruneRemoteBackupArchives(dest('webdav'),1,newest),0);
  assert.deepEqual(deleted, ['/root/backups/'+old]);
});

test('S3 pagination fails closed if provider repeats or omits continuation', async ctx => {
  let next = '<NextContinuationToken>A</NextContinuationToken>';
  const req = ctx.mock.method(globalThis, 'fetch', async (_u: string, init: RequestInit) => {
    assert.equal(init.method,'GET');
    return new Response('<ListBucketResult><IsTruncated>true</IsTruncated>'+next+'</ListBucketResult>');
  });
  await assert.rejects(()=>pruneRemoteBackupArchives(dest('s3'), 1,'nodewarden_backup_20261202_120000.zip'), /Incomplete/);
  assert.equal(req.mock.callCount(),2);
  next = '';
  await assert.rejects(()=>pruneRemoteBackupArchives(dest('s3'), 1,'nodewarden_backup_20261202_120000.zip'), /Incomplete/);
  assert.equal(req.mock.callCount(),3);
});

test('one schedule pass attempts a failing and healthy destination once each, reports partial failure, releases lease', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite); await ensureStorageSchema(db);
  const env = { DB: db, JWT_SECRET: 'non-production-fixture-key' } as Env;
  const dav = dest('webdav'), s3 = dest('s3');
  for (const d of [dav,s3]) {
    d.schedule = { ...d.schedule, enabled: true, startTime: new Date().toISOString().slice(11,16), retentionCount:null };
  }
  const storage = new StorageService(db); await saveBackupSettings(storage,env,{destinations:[dav,s3]});
  const fake = state(); const runner = new BackupTransferRunner(fake as unknown as DurableObjectState,env);
  const puts: string[] = []; let uploaded = new Uint8Array();
  ctx.mock.method(globalThis,'fetch', async (url: URL|string, init: RequestInit) => {
    const host = new URL(url).hostname;
    if (init.method === 'MKCOL') return new Response(null, {status:201});
    if (init.method === 'PUT') {
      puts.push(host);
      assert.ok(puts.length <= 2,'unexpected re-attempt');
      if (host === 'dav.example') return new Response(null,{status:503});
      uploaded = new Uint8Array(await new Response(init.body).arrayBuffer());
      return new Response(null,{status:200});
    }
    assert.equal(init.method,'GET'); assert.equal(host,'objects.example');
    // Simulate another request arriving after an expired persisted heartbeat
    // while the first request is still alive, waiting on provider I/O.
    const lease = [...fake.map.values()][0] as {expiresAtMs:number};
    lease.expiresAtMs = 0;
    assert.equal((await runner.fetch(post('run-scheduled-backups'))).status,409);
    return new Response(uploaded);
  });
  const reply = await runner.fetch(post('run-scheduled-backups')); const body = await reply.json();
  assert.equal(reply.status,502); assert.equal(body.completed,1); assert.equal(body.failed,1); assert.equal(body.ok,false);
  assert.deepEqual(puts,['dav.example','objects.example']); assert.equal(fake.map.size,0);
  const outcomes = await loadBackupSettings(storage,env);
  assert.ok(outcomes.destinations.find(d=>d.id===dav.id)?.runtime.lastErrorAt);
  assert.ok(outcomes.destinations.find(d=>d.id===s3.id)?.runtime.lastSuccessAt);
});

test('attachment helpers distinguish true 404s from provider outages for both single and batch reads', async ctx => {
  const runner = new BackupTransferRunner(state() as unknown as DurableObjectState,{} as Env);
  const destination = dest('webdav'); let status = 503;
  ctx.mock.method(globalThis, 'fetch', async () => new Response(null,{status}));
  for (const [path,keys] of [['download-remote-attachment',{blobName:'c/a'}],['download-remote-attachment-batch',{blobNames:['c/a']}]] as const) {
    status = 503; assert.equal((await runner.fetch(post(path,{destination,...keys}))).status,502);
    status = 404; assert.equal((await runner.fetch(post(path,{destination,...keys}))).status,path.endsWith('batch')?200:404);
  }
});

test('invalid archive metadata/remote size and injected final-swap failure leave original SQLite state and release gate', async ctx => {
  const sqlite = new DatabaseSync(':memory:'); ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite); await ensureStorageSchema(db);
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES ('u','user@fixture.test','fixture','fixture',0,1,'s','d','d');
    INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES ('c','u',1,'{}','d','d');
    INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('a','c','attachment',2,'2 B')`);
  let writes = 0;
  const env = { DB:db, ATTACHMENTS:{get:async()=>({size:2,body:new Response(Uint8Array.of(1,2)).body}),put:async()=>{writes++;}} } as unknown as Env;
  const a = await buildBackupArchive(env,new Date(0)); const files=unzipSync(a.bytes);
  const encode = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
  const manifest = structuredClone(a.manifest); manifest.attachmentBlobs![0].blobName = 'other/attachment';
  assert.throws(()=>parseBackupArchive(zipSync({...files,'manifest.json':encode(manifest)}),{allowExternalAttachmentBlobs:true}),/attachment manifest/);
  const rows = JSON.parse(new TextDecoder().decode(files['db.json']));
  assert.throws(()=>parseBackupArchive(zipSync({...files,'db.json':encode({...rows,attachments:[null]})})), /table attachments/);
  delete files['attachments/c/a.bin'];
  const archive=zipSync(files);
  sqlite.exec("UPDATE ciphers SET data='old state'");
  await assert.rejects(()=>importRemoteBackupArchiveBytes(archive,env,'u',true,{loadAttachment:async()=>Uint8Array.of(4)}),/size does not match/);
  sqlite.exec("CREATE TRIGGER abort_swap BEFORE INSERT ON ciphers BEGIN SELECT RAISE(ABORT,'fixture swap interruption'); END");
  await assert.rejects(()=>importRemoteBackupArchiveBytes(archive,env,'u',true,{loadAttachment:async()=>Uint8Array.of(1,2)}),/fixture swap interruption/);
  assert.equal(sqlite.prepare("SELECT data FROM ciphers WHERE id='c'").get()?.data,'old state');
  assert.equal(sqlite.prepare("SELECT count(*) AS n FROM config WHERE key='backup.restore.active.v1'").get()?.n,0);
  assert.equal(writes,0);
});

for (const type of ['webdav','s3'] as const) {
  test(type + ': incremental archive/blob upload, exact read-back, fresh restore, and failed verification preserving old backups', async ctx => {
    const sqlite = new DatabaseSync(':memory:'); const fresh = new DatabaseSync(':memory:');
    ctx.after(()=>{sqlite.close(); fresh.close();});
    const { db } = createSqliteD1(sqlite); const target = createSqliteD1(fresh).db;
    await ensureStorageSchema(db); await ensureStorageSchema(target);
    sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
      VALUES ('u','u@fixture.test','fixture','fixture',0,1,'s','d','d');
      INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES ('c','u',1,'fixture','d','d');
      INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES ('a','c','ciphertext',3,'3 B')`);
    const env = {DB:db,JWT_SECRET:'non-production-fixture-key',ATTACHMENTS:{
      get:async (key: string)=> key==='c/a' ? {size:3,body:new Response(Uint8Array.of(7,1,9)).body} : null,
    }} as unknown as Env;
    const helper = new BackupTransferRunner(state() as unknown as DurableObjectState,env);
    const verificationBatches: number[] = [];
    env.BACKUP_TRANSFER_RUNNER = {idFromName:(name:string)=>name,get:()=>({fetch:(url:string,init:RequestInit)=>{
      if (url.endsWith('/verify-attachment-chunk')) verificationBatches.push(JSON.parse(String(init.body)).attachments.length);
      return helper.fetch(new Request(url,init));
    }})} as unknown as Env['BACKUP_TRANSFER_RUNNER'];
    const d = dest(type); d.includeAttachments=true; d.schedule.retentionCount=null;
    const storage = new StorageService(db); await saveBackupSettings(storage,env,{destinations:[d]});
    const remote = new Map<string, Uint8Array>(); const old='nodewarden_backup_20251130_120000.zip';
    remote.set(old,Uint8Array.of(9)); let corrupt=false, blobPuts=0, verified=0, archivePuts=0;
    ctx.mock.method(globalThis,'fetch', async (url:string|URL, init: RequestInit) => {
      const u = new URL(url);
      assert.equal(init.redirect,'manual');
      if (init.method === 'MKCOL') return new Response(null,{status:201});
      const key = u.pathname.split('/backups/')[1];
      assert.ok(key,'failed or disabled retention must not enumerate prior recovery points');
      if(init.method==='PUT'){
        if(key==='attachments/c/a') blobPuts++;
        if(key.endsWith('.zip')) archivePuts++;
        remote.set(key,new Uint8Array(await new Response(init.body).arrayBuffer()));
        return new Response(null,{status:201});
      }
      if(init.method==='DELETE'){assert.notEqual(key,old);remote.delete(key);return new Response(null,{status:204});}
      assert.equal(init.method,'GET');
      const read=remote.get(key); if(!read)return new Response(null,{status:404});
      const copy=Uint8Array.from(read);
      if(key.endsWith('.zip')){verified++;if(corrupt)copy[0]^=1;}
      // A stale provider header must not hide a truncated or oversized blob.
      return new Response(copy,{headers:{'Content-Length':key==='attachments/c/a' ? '3' : String(copy.length)}});
    });
    const {executeConfiguredBackup}=await import('../src/handlers/backup');
    const res=await executeConfiguredBackup(env,storage,null,'scheduled',d.id);
    assert.equal(verified,1);assert.equal(blobPuts,1);
    const session=createRemoteBackupTransferSession(d);
    const archive=await session.download(res.fileName);
    const restored = new Map<string, Uint8Array>();
    const targetEnv={DB:target,JWT_SECRET:env.JWT_SECRET,ATTACHMENTS_KV:{
      put:async (key:string,bytes:Uint8Array)=>restored.set(key,bytes),
    }} as unknown as Env;
    const outcome=await importRemoteBackupArchiveBytes(archive.bytes,targetEnv,'actor',false,{
      loadAttachment:async(name)=>(await session.download('attachments/'+name)).bytes,
    });
    assert.equal(outcome.result.imported.attachmentFiles,1);
    assert.deepEqual(restored.get('c/a'), Uint8Array.of(7,1,9));
    assert.equal(fresh.prepare("SELECT data FROM ciphers WHERE id='c'").get()?.data,'fixture');
    d.schedule.retentionCount=1;await saveBackupSettings(storage,env,{destinations:[d]});
    const run = () => executeConfiguredBackup(env,storage,null,'scheduled',d.id);
    const blob = remote.get('attachments/c/a')!;
    for (const damaged of [blob.slice(0, 2), Uint8Array.of(7,1,9,4), null]) {
      if (damaged) remote.set('attachments/c/a', damaged);
      else remote.delete('attachments/c/a');
      await assert.rejects(run, /size mismatch|byte limit|not found/);
    }
    assert.equal(blobPuts,1);
    assert.equal(archivePuts,1);
    assert.ok(remote.has(res.fileName));assert.ok(remote.has(old));
    remote.set('attachments/c/a',blob);
    corrupt=true;
    await assert.rejects(()=>executeConfiguredBackup(env,storage,null,'scheduled',d.id),/verification failed after 3/);
    assert.ok(remote.has(res.fileName));assert.ok(remote.has(old));assert.equal(blobPuts,1);
    corrupt=false;
    sqlite.exec('UPDATE attachments SET size=4');
    const previousPuts = archivePuts;
    await assert.rejects(run, /size mismatch/);
    assert.equal(archivePuts,previousPuts);
    assert.equal(blobPuts,1, 'invalid source metadata must not overwrite an existing remote object');
    assert.ok(remote.has(res.fileName));assert.ok(remote.has(old));

    sqlite.exec('UPDATE attachments SET size=3');
    const indexPath = 'attachments/.nodewarden-attachment-index.v1.json';
    const index = JSON.parse(new TextDecoder().decode(remote.get(indexPath)));
    for (let i = 0; i < 60; i++) {
      sqlite.prepare("INSERT INTO attachments(id,cipher_id,file_name,size,size_name) VALUES (?,'c','fixture',3,'3 B')").run(`b${i}`);
      index.blobs[`c/b${i}`] = { sizeBytes: 3 };
      remote.set(`attachments/c/b${i}`, blob);
    }
    remote.set(indexPath, new TextEncoder().encode(JSON.stringify(index)));
    verificationBatches.length = 0;
    d.schedule.retentionCount = null;
    await saveBackupSettings(storage,env,{destinations:[d]});
    await run();
    assert.equal(verificationBatches.reduce((sum,n)=>sum+n,0),61);
    assert.ok(verificationBatches.every(n=>n < 50));
    for (const size of [-1, 1.5, 100 * 1024 * 1024 + 1]) {
      sqlite.prepare('UPDATE attachments SET size=?').run(size);
      await assert.rejects(() => buildBackupArchive(env), /attachment size is invalid/);
    }
  });
}
