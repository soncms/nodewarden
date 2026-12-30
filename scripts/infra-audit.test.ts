import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { StorageService } from '../src/services/storage';
import { handleAdminListUsers } from '../src/handlers/admin';
import worker from '../src/index';
import type { Env, User } from '../src/types';
import { buildServiceWorkerSource } from '../webapp/vite.config';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { NotificationsHub } from '../src/durable/notifications-hub';

test('admin directory projects only summary fields and checks all factors in one D1 statement', async t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const { db: d1 } = createSqliteD1(db);
  await new StorageService(d1).initializeDatabase();
  const user = db.prepare(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES(?,?,'never-disclose','key',0,600000,'stamp',?,?)`);
  for (let i = 0; i < 6; i++) user.run(String(i), i+'@example.test', String(i), String(i));
  db.exec(`UPDATE users SET totp_secret='private' WHERE id='1';
    UPDATE users SET yubikey_key5='private' WHERE id='3';
    UPDATE users SET status='banned' WHERE id='5';
    INSERT INTO webauthn_credentials(id,user_id,purpose,name,public_key,credential_id,created_at,updated_at) VALUES
    ('p','2','twoFactor','dev','key','c','0','0'), ('p2','4','login','dev','key','c2','0','0');`);
  const sqlCalls: string[] = [];
  const env = { DB: { prepare: (sql: string) => { sqlCalls.push(sql); return d1.prepare(sql); } } } as unknown as Env;
  const req = new Request('https://vault.test/api/admin/users');
  const denied = await handleAdminListUsers(req, env, { role: 'user', status: 'active' } as User);
  assert.equal(denied.status, 403); assert.equal(sqlCalls.length, 0);
  const res = await handleAdminListUsers(req, env, { role: 'admin', status: 'active' } as User);
  const body = await res.json() as {data: Array<Record<string, unknown>>, continuationToken: null};
  assert.equal(sqlCalls.length, 1);
  assert.equal(body.continuationToken, null);
  assert.deepEqual(body.data.map(row => row.id), ['0','1','2','3','4','5']);
  assert.deepEqual(body.data.map(row => row.twoFactorEnabled), [false,true,true,true,false,false]);
  assert.equal(body.data[5].status, 'banned');
  assert.deepEqual(Object.keys(body.data[0]).sort(), ['creationDate','email','id','name','object','revisionDate','role','status','twoFactorEnabled']);
});

test('API preflight answers without database or push initialization and hidden vault stays hidden', async () => {
  const preflight = new Request('https://vault.test/api/config/', { method: 'OPTIONS',
    headers: { Origin: 'https://vault.test', 'Access-Control-Request-Headers': 'X-Example' } });
  const ctx = { waitUntil() { assert.fail('preflight must not schedule work'); } } as unknown as ExecutionContext;
  const res = await worker.fetch(preflight, {} as Env, ctx);
  assert.equal(res.status, 204); assert.equal(res.headers.get('Access-Control-Allow-Origin'), 'https://vault.test');
  assert.match(res.headers.get('Access-Control-Allow-Headers')!, /X-Example/);
  assert.equal((await worker.fetch(new Request('https://vault.test/', { method: 'OPTIONS' }), { HIDE_WEB_VAULT: '1' } as Env, ctx)).status, 404);
});

test('notification fanout reuses the frame for each protocol and obeys handshake/kind/device filtering', async () => {
  const binaryFrames: unknown[] = [], textFrames: unknown[] = [];
  let unexpectedDeliveries = 0;
  const sockets = Array.from({length: 12}, (_,n) => ({
    deserializeAttachment: () => ({ kind: 'user', handshakeComplete: true, protocol: n < 10 ? 'messagepack' : 'json' }),
    send: (frame: unknown) => (n < 10 ? binaryFrames : textFrames).push(frame),
  }));
  const hub = Object.create(NotificationsHub.prototype);
  hub.ctx = {getWebSockets(tag: string) {
    assert.equal(tag, 'device:test');
    return [...sockets, ...[{kind:'user',handshakeComplete:false},{kind:'anonymous-auth-request',handshakeComplete:true}].map(attachment => ({
      deserializeAttachment: () => attachment, send() { unexpectedDeliveries++; }
    }))];
  }};
  const response = await hub.fetch(new Request('https://hub/internal/notify', { method: 'POST', body: JSON.stringify({
    targetDeviceIdentifier:'test', payload:{ Id:'sample' }, updateType:1, contextId:'cid',
  }) }));
  assert.equal(response.status,204);
  assert.equal(unexpectedDeliveries, 0);
  assert.equal(binaryFrames.length,10); assert.equal(new Set(binaryFrames).size,1);
  assert.equal(textFrames.length,2); assert.equal(textFrames[0],textFrames[1]);
  assert.equal(JSON.parse(String(textFrames[0]).slice(0,-1)).arguments[0].Payload.Id,'sample');
});

test('generated service worker keeps API aliases out of shell and runtime caches', () => {
  const origin = 'https://vault.test';
  const listeners = new Map<string, Function>();
  runInNewContext(buildServiceWorkerSource([], 'test'), {
    self: {location:{origin},addEventListener(name: string, fn: Function){listeners.set(name,fn);}}, URL, Set
  });
  for (const path of ['/devices', '/AUTH-REQUESTS/abc', '/webauthn/list', '/.well-known/test', '/fill-assist/test', '/v1/assetlinks:check', '/web-bootstrap/', '/settings/domains', '/accounts/kdf','/cdn-cgi/image','/api/config']) {
    listeners.get('fetch')!({ request: { method:'GET', mode:'navigate', url: origin+path, headers: new Headers() },
      respondWith() { assert.fail(path+' must remain network-only'); }, waitUntil(){assert.fail('no revalidation');} });
  }
});

test('online navigation immediately returns the new shell over a stale cached shell and warms only missing assets', async () => {
  const origin = 'https://vault.test';
  const requests: string[] = [], puts: string[] = [], additions: string[] = [];
  const cache = {put: async (path: string) => { puts.push(path); },
    keys: async () => [], add: async (path: string) => { additions.push(path); },
    match: async (key: string) => key === '/' ? new Response('stale shell') : key === '/assets/ready-123.js' ? new Response('installed') : undefined};
  const listeners = new Map<string, Function>();
  const context = {
    self:{location:{origin},addEventListener(name: string, fn: Function){listeners.set(name,fn);}}, URL, Set, AbortSignal, navigator:{onLine:true}, caches:{open:async()=>cache},
    fetch:async (path: string) => {requests.push(path);return new Response('<script src="/assets/ready-123.js"></script><script src="/assets/new-abc.js"></script>', {headers:{'Content-Type':'text/html; charset=utf-8'}});}
  };
  runInNewContext(buildServiceWorkerSource([], 'test'), context);
  const navigate = async () => {
    let response!: Promise<Response>, saved!: Promise<void>;
    listeners.get('fetch')!({ request: {method:'GET', mode:'navigate', url:origin+'/vault', headers:new Headers()},
      respondWith(value: Promise<Response>) {response=value;}, waitUntil(value: Promise<void>) {saved=value;} });
    const html = await (await response).text();
    await saved;
    return html;
  };
  assert.match(await navigate(), /new-abc/);
  assert.deepEqual(requests,['/']); assert.deepEqual(puts,['/','/index.html']); assert.deepEqual(additions,['/assets/new-abc.js']);
  context.fetch = async () => { throw new Error('offline'); };
  assert.equal(await navigate(), 'stale shell');
  context.fetch = async () => new Response('hidden', {status:404});
  assert.equal(await navigate(), 'hidden');
});

test('connector caches a static key rather than retaining per-session URL data', async () => {
  const puts: string[] = [];
  const req = new Request('https://vault.test/webauthn-connector.html?session=synthetic');
  await runInNewContext(buildServiceWorkerSource([], 'test')+'\nconnectorNavigation(req)', {
    req, self:{addEventListener(){}}, URL, Set,
    caches:{open:async()=>({keys:async()=>[],put:async(key:string)=>{puts.push(key);}})},
    fetch:async()=>new Response('connector'),
  });
  assert.deepEqual(puts,['/webauthn-connector.html']);
});
