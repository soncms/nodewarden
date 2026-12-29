import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { StorageService } from '../src/services/storage';
import { handleAuthenticatedRoute } from '../src/router-authenticated';
import { handlePublicRoute } from '../src/router-public';

const owner = '00000000-0000-4000-8000-000000000001';
const other = '00000000-0000-4000-8000-000000000002';
const item = '00000000-0000-4000-8000-000000000003';
const future = '2099-12-31T23:59:59.999Z';
const second = '2100-01-01T00:00:00.000Z';

function fixture(ctx: TestContext) {
  const sql = new DatabaseSync(':memory:');
  ctx.after(async () => { await new Promise((resolve) => setImmediate(resolve)); sql.close(); });
  sql.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  for (const id of [owner, other]) sql.prepare(`INSERT INTO users
    (id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES(?,?,'inert','opaque',0,1,'fixture',?,?)`).run(id, `${id}@example.test`, future, future);
  const { db } = createSqliteD1(sql);
  const storage = new StorageService(db);
  const env: any = { DB: db, NOTIFICATIONS_HUB: { idFromName: (id: string) => id, get: () => ({ fetch: async () => new Response(null, { status: 204 }) }) } };
  const route = async (request: Request, user = owner) => {
    const response = await handleAuthenticatedRoute(request, env, user, { id: user, email: `${user}@example.test`, status: 'active' } as any,
      new URL(request.url).pathname, request.method);
    assert.ok(response);
    return response;
  };
  return { sql, db, storage, env, route };
}

test('first revision reads return the committed winner; 12 concurrent writes advance past a future clock', async ctx => {
  const { sql, db, storage } = fixture(ctx);
  const prepare = db.prepare.bind(db); let initialize = true;
  ctx.mock.method(db, 'prepare', (q: string) => {
    const statement = prepare(q);
    if (!initialize || !q.startsWith('SELECT revision_date')) return statement;
    const first = statement.first.bind(statement);
    Object.assign(statement, { first: async () => {
      const result = await first(); initialize = false;
      sql.prepare('INSERT INTO user_revisions VALUES (?,?)').run(owner, future);
      return result;
    } });
    return statement;
  });
  assert.equal(await storage.getRevisionDate(owner), future);
  const revisions = await Promise.all(Array.from({length: 12}, () => storage.updateRevisionDate(owner)));
  assert.deepEqual(revisions.map(Date.parse).sort((a,b) => a-b), Array.from({length: 12}, (_,i) => Date.parse(future) + i + 1));
  assert.equal(await storage.getRevisionDate(owner), revisions.sort().at(-1));
  assert.equal(sql.prepare('SELECT COUNT(*) n FROM user_revisions WHERE user_id = ?').get(other)?.n, 0);
});

test('bulk cipher edits advance item revisions when worker time lags and do not touch another owner', async ctx => {
  const { sql, storage } = fixture(ctx);
  const seed = sql.prepare('INSERT INTO ciphers (id,user_id,type,name,data,created_at,updated_at) VALUES(?,?,1,\'opaque\',\'{}\',?,?)');
  seed.run(item, owner, future, future); seed.run(other, other, future, future);
  await storage.bulkSoftDeleteCiphers([item, other], owner);
  assert.equal((await storage.getCipherForUser(item, owner))?.updatedAt, second);
  await storage.bulkRestoreCiphers([item, other], owner);
  assert.equal((await storage.getCipherForUser(item, owner))?.updatedAt, '2100-01-01T00:00:00.001Z');
  assert.equal((await storage.getCipherForUser(other, other))?.updatedAt, future);
});

for (const table of ['folders', 'sends'] as const) {
  test(`${table}: overlapping owner edits cannot resurrect a deleted row or overwrite a newer edit`, async ctx => {
    const { sql, route } = fixture(ctx);
    const seed = () => table === 'folders'
      ? sql.prepare('INSERT INTO folders VALUES(?,?,?,?,?)').run(item,owner,'old',future,future)
      : sql.prepare(`INSERT INTO sends(id,user_id,type,name,data,key,created_at,updated_at,deletion_date) VALUES(?,?,0,'old','{}','opaque',?,?,?)`).run(item,owner,future,future,future);
    const edit = (between?: () => void) => {
      const req = new Request('https://vault.example.test/api/' + table + '/' + item, {method:'PUT', body: JSON.stringify({name:'edit'})});
      if (between) req.json = async () => { between(); return {name:'edit'}; };
      return req;
    };
    seed();
    assert.equal((await route(edit(),other)).status,404);
    assert.equal((await route(edit(() => { sql.prepare('DELETE FROM ' + table + ' WHERE id=?').run(item); }))).status,409);
    assert.equal(sql.prepare('SELECT name FROM ' + table + ' WHERE id=?').get(item),undefined);
    seed();
    assert.equal((await route(edit(() => { sql.prepare('UPDATE ' + table + ' SET name=?,updated_at=? WHERE id=?').run('other edit',second,item); }))).status,409);
    assert.equal(sql.prepare('SELECT name FROM ' + table + ' WHERE id=?').get(item)?.name,'other edit');
    assert.equal((await route(edit())).status,200);
    assert.equal(sql.prepare('SELECT updated_at FROM ' + table + ' WHERE id=?').get(item)?.updated_at,'2100-01-01T00:00:00.001Z');
  });
}

test('bulk folder cleanup uses two write statements for 250 ids, including legacy folder references', async ctx => {
  const { sql, db, storage } = fixture(ctx);
  const folder = sql.prepare('INSERT INTO folders VALUES(?,?,?,?,?)');
  const ids = Array.from({length:250}, (_,i) => 'folder-' + i);
  for (const id of ids) folder.run(id,owner,'name',future,future);
  folder.run(other,other,'keep',future,future);
  const cipher = sql.prepare('INSERT INTO ciphers(id,user_id,type,data,created_at,updated_at) VALUES(?,?,1,?,?,?)');
  for (const [i, key] of ['folderId','folder_id'].entries()) cipher.run('owned-' + i,owner,JSON.stringify({[key]:ids[0]}),future,future);
  cipher.run('other-cipher',other,JSON.stringify({folderId:other}),future,future);
  const batch = db.batch.bind(db); const counts: number[] = [];
  ctx.mock.method(db, 'batch', (statements: any[]) => { counts.push(statements.length); return batch(statements); });
  await storage.bulkDeleteFolders(ids,owner);
  assert.deepEqual(counts,[2]);
  assert.equal((await storage.getAllFolders(owner)).length,0);
  assert.equal((await storage.getAllFolders(other)).length,1);
  for (const row of sql.prepare('SELECT data,updated_at FROM ciphers WHERE user_id=?').all(owner)) {
    assert.equal(row.data,'{}'); assert.equal(row.updated_at,second);
  }
  assert.equal(sql.prepare('SELECT updated_at FROM ciphers WHERE user_id=?').get(other)?.updated_at,future);
});

test('sync shares no browser cache, uses the authenticated user, and tolerates unavailable edge cache', async ctx => {
  const { route, db } = fixture(ctx);
  const prepare = db.prepare.bind(db); let userReads = 0;
  ctx.mock.method(db,'prepare',(q: string) => { if (/FROM\s+users\b/i.test(q)) userReads++; return prepare(q); });
  const previous = Object.getOwnPropertyDescriptor(globalThis,'caches');
  ctx.after(() => { if (previous) Object.defineProperty(globalThis,'caches',previous); else Reflect.deleteProperty(globalThis,'caches'); });
  const responses = new Map<string, Response>(); let unavailable = false, hits = 0;
  Object.defineProperty(globalThis,'caches',{configurable:true,value:{default:{
    match: async (request: Request) => { if (unavailable) throw Error('fixture offline'); const hit = responses.get(request.url); if (hit) hits++; return hit?.clone(); },
    put: async (request: Request,response: Response) => { if (unavailable) throw Error('fixture offline'); responses.set(request.url,response); }
  }}});
  for (const user of [owner,owner,other,other,owner]) {
    const res = await route(new Request('https://vault.example.test/api/sync?excludeDomains=true&excludeSends=true'),user);
    assert.equal(res.status,200); assert.equal(res.headers.get('Cache-Control'),'private, no-store');
    const body = await res.json() as any;
    assert.equal(body.profile.id,user); assert.equal(body.domains,null); assert.deepEqual(body.sends,[]);
    if (hits === 2) unavailable = true;
  }
  assert.equal(responses.size,2); assert.equal(hits,2); assert.equal(userReads,0);
});

test('domain updates reject malformed input without advancing revision and skip duplicate readback', async ctx => {
  const { db,route,storage } = fixture(ctx);
  const prepare = db.prepare.bind(db); let reads = 0;
  ctx.mock.method(db,'prepare',(q: string) => { if (/SELECT .* FROM domain_settings/i.test(q)) reads++; return prepare(q); });
  const write = (body:string) => route(new Request('https://vault.example.test/api/settings/domains',{method:'PUT',body}));
  const revision = await storage.getRevisionDate(owner);
  for (const malformed of ['not JSON','[]','null']) assert.equal((await write(malformed)).status,400);
  assert.equal(await storage.getRevisionDate(owner),revision);
  assert.equal(reads,0);
  const res = await write(JSON.stringify({EquivalentDomains:[['one.test','two.test']]})); assert.equal(res.status,200);
  assert.deepEqual((await res.json() as any).equivalentDomains,[['one.test','two.test']]); assert.equal(reads,1);
  assert.deepEqual((await storage.getUserDomainSettings(other)).equivalentDomains,[]);
});

test('public Fill Assist manifest points to the exact advertised file and schema; unconfigured link check stays false', async ctx => {
  const { env } = fixture(ctx);
  const get = async (path: string) => {
    const response = await handlePublicRoute(new Request('https://vault.example.test' + path),env,path,'GET',async () => null);
    assert.ok(response); return response;
  };
  const manifest = await (await get('/fill-assist/manifest.json')).json() as any;
  const map = manifest.maps.forms.v1;
  const forms = await (await get('/fill-assist/' + map.filename)).text();
  assert.equal('sha256:' + createHash('sha256').update(forms).digest('hex'),map.cid);
  assert.deepEqual(JSON.parse(forms).hosts,{});
  const schema = await (await get('/fill-assist/' + map.schema)).json() as any;
  assert.deepEqual(schema.required,['schemaVersion','hosts']);
  assert.equal((await get('/fill-assist/unknown.json')).status,404);
  assert.equal((await (await get('/api/v1/assetlinks:check')).json() as any).linked,false);
});

test('single folder deletion batches the folder and legacy cipher cleanup together', async ctx => {
  const { sql, db, route } = fixture(ctx);
  sql.prepare('INSERT INTO folders VALUES(?,?,?,?,?)').run(item,owner,'old',future,future);
  sql.prepare('INSERT INTO ciphers(id,user_id,type,folder_id,data,created_at,updated_at) VALUES(?,?,1,?,?,?,?)')
    .run('cipher',owner,item,JSON.stringify({folderId:item}),future,future);
  const batch = db.batch.bind(db); const writes: number[] = [];
  ctx.mock.method(db,'batch',(statements: any[]) => { writes.push(statements.length); return batch(statements); });
  assert.equal((await route(new Request('https://vault.example.test/api/folders/' + item,{method:'DELETE'}))).status,204);
  assert.deepEqual(writes,[2]);
  const row = sql.prepare('SELECT folder_id,data FROM ciphers WHERE id=?').get('cipher')!;
  assert.equal(row.folder_id,null); assert.equal(row.data,'{}');
  assert.equal(sql.prepare('SELECT id FROM folders WHERE id=?').get(item),undefined);
});

test('upgraded database preserves legacy vault rows and advances pre-existing revisions', async ctx => {
  const { sql, storage, route } = fixture(ctx);
  sql.exec(`INSERT OR REPLACE INTO config(key,value) VALUES('schema.version','outdated');
    DROP TABLE webauthn_challenges;`);
  sql.prepare('INSERT INTO folders VALUES(?,?,?,?,?)').run(item,owner,'legacy',future,future);
  sql.prepare('INSERT INTO user_revisions VALUES(?,?)').run(owner,future);
  await storage.initializeDatabase();
  const req = new Request('https://vault.example.test/api/folders/' + item,{method:'PUT',body:JSON.stringify({name:'new'})});
  assert.equal((await route(req)).status,200);
  assert.equal((await storage.getFolderForUser(item,owner))?.name,'new');
  assert.equal(await storage.getRevisionDate(owner),second);
  assert.notEqual(sql.prepare("SELECT value FROM config WHERE key='schema.version'").get()?.value,'outdated');
  assert.ok(sql.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='webauthn_challenges'").get());
});
