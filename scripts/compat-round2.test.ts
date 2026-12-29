import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { handleAdminRoute } from '../src/router-admin';
import { StorageService } from '../src/services/storage';
import { NotificationsHub } from '../src/durable/notifications-hub';
import type { User, Env } from '../src/types';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { buildServiceWorkerSource } from '../webapp/vite.config';

async function adminFixture(t: {after: (fn: () => void) => void}) {
  const sql = new DatabaseSync(':memory:'); t.after(() => sql.close());
  const {db, batchCalls} = createSqliteD1(sql);
  sql.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  const storage = new StorageService(db);
  const now = new Date().toISOString();
  sql.prepare(`INSERT INTO users(id,email,role,status,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES('aa','admin@example.test','admin','active','testproof','key',0,600000,'stamp',?,?)`).run(now,now);
  const actor = (await storage.getUserById('aa'))!;
  async function route(path: string, method = 'GET', body?: Record<string, unknown>, user: User = actor) {
    const url = new URL('/api/admin/' + path, 'https://vault.test');
    const req = new Request(url, {method, ...(body ? {body: JSON.stringify(body), headers:{'Content-Type':'application/json'}} : {})});
    const res = await handleAdminRoute(req, {DB:db} as Env, user, url.pathname, method);
    assert.ok(res, 'expected admin dispatch for '+path); return res;
  }
  return {sql, route, actor, batchCalls, now};
}

test('admin invite lifecycle uses scoped deletion and omits bearer codes from retained audit metadata', async t => {
  const {route,sql,actor} = await adminFixture(t);
  for (const path of ['users','logs','logs/settings','invites']) {
    assert.equal((await route(path, 'GET', undefined, {...actor, role:'user'})).status, 403);
  }
  assert.equal((await route('invites','POST',{})).status,400);
  const proof = {masterPasswordHash:'testproof'};
  const one = await route('invites','POST',proof), two = await route('invites','POST',proof);
  assert.equal(one.status,201); assert.equal(two.status,201);
  const {code} = await one.json(); const {code: expired} = await two.json();
  assert.notEqual(code,expired);
  sql.prepare("UPDATE invites SET expires_at = '2000-01-01T00:00:00.000Z' WHERE code = ?").run(expired);
  assert.deepEqual((await (await route('invites')).json()).data.map((r: {code:string})=>r.code),[code]);
  assert.equal((await (await route('invites?includeInactive=true')).json()).data.length,2);
  for (const scope of ['scope=typo','scope=invalid&scope=all']) {
    assert.equal((await route('invites?'+scope,'DELETE',proof)).status,400);
  }
  assert.deepEqual(await (await route('invites?scope=invalid','DELETE',proof)).json(),{deleted:1});
  assert.equal((await route('invites/'+code,'DELETE',proof)).status,204);
  const row = sql.prepare("SELECT metadata FROM audit_logs WHERE action='admin.invite.delete'").get();
  assert.equal(JSON.parse(String(row!.metadata)).path,'/api/admin/invites/[redacted]');
  assert.equal(String(row!.metadata).includes(code),false);
  assert.equal((await route('invites/'+code,'DELETE',proof)).status,404);
});

test('admin audit settings, accurate filtered totals, stable pagination ties and log clear', async t => {
  const {route,sql,now,batchCalls} = await adminFixture(t);
  assert.equal((await (await route('logs/settings','PUT',{retentionDays:30})).json()).retentionDays,30);
  assert.equal((await (await route('logs/settings')).json()).retentionDays,30);
  const insert = sql.prepare(`INSERT INTO audit_logs(id,actor_user_id,action,category,level,target_type,target_id,created_at)
    VALUES(?,NULL,'fixture.event','security','warning','user','aa',?)`);
  for(let i=0;i<7;i++) insert.run('event-'+i,now);
  const query = 'logs?limit=2&level=warning&q=ADMIN%40example.test';
  const before = batchCalls();
  const page = await (await route(query)).json();
  assert.equal(batchCalls()-before,1);
  assert.equal(page.total,7); assert.equal(page.continuationToken,'2');
  assert.deepEqual(page.data.map((r:{id:string})=>r.id),['event-6','event-5']);
  const last = await (await route(query+'&offset=6')).json();
  assert.equal(last.total,7); assert.equal(last.hasMore,false); assert.equal(last.data[0].id,'event-0');
  const past = await (await route(query+'&offset=20')).json();
  assert.equal(past.total,7); assert.equal(past.data.length,0); assert.equal(past.continuationToken,null);
  const absent = await (await route('logs?category=other')).json(); assert.equal(absent.total,0);
  for(const q of ['limit=0','offset=-1','limit=1.25','offset=abc']) assert.equal((await route('logs?'+q)).status,400);
  assert.equal((await (await route('logs','DELETE')).json()).deleted,8);
  assert.equal((await (await route('logs')).json()).data[0].action,'admin.audit.clear');
});

test('notification alarm pages expired tickets and schedules the earliest live ticket', async () => {
  const now = Date.now();
  const data = new Map<string,{expiresAt:number}>();
  for(let i=0;i<304;i++) data.set('ws-token:'+String(i).padStart(4,'0'),{expiresAt:i===100?now+180000:i===303?now+120000:now-5000});
  const deleted: number[] = [], alarms: number[] = [], cursors:(string|undefined)[] = [];
  const hub = Object.create(NotificationsHub.prototype);
  hub.ctx = {storage:{
    list: async ({prefix,startAfter,limit}:{prefix:string,startAfter?:string,limit:number}) => {
      assert.ok(limit>0 && limit<=128); cursors.push(startAfter);
      return new Map([...data].filter(([k]) => k.startsWith(prefix) && (!startAfter || k>startAfter)).slice(0,limit));
    },
    delete: async (keys:string[]) => {assert.ok(keys.length<=128);deleted.push(keys.length);keys.forEach(k=>data.delete(k));},
    setAlarm: async (value:number) => alarms.push(value),
  }};
  await hub.alarm();
  assert.deepEqual(cursors,[undefined,'ws-token:0127','ws-token:0255']);
  assert.equal(deleted.reduce((a,b)=>a+b,0),302); assert.deepEqual(alarms,[now+120000]);
  assert.deepEqual([...data.keys()],['ws-token:0100','ws-token:0303']);
});

test('public connector scripts revalidate online, reuse the refreshed copy offline, and deep links use canonical shell', async () => {
  const origin = 'https://vault.test';
  const listeners = new Map<string,Function>();
  const shell = new Map([['/','current shell'],['/vault','outdated shell']]);
  const runtime = new Map<string,string>(); const fetches:string[]=[]; let online=true;
  runInNewContext(buildServiceWorkerSource([], 'test'), {
    self:{location:{origin},addEventListener:(k:string,fn:Function)=>listeners.set(k,fn)},
    URL,Set,Response,navigator:{onLine:false},
    caches:{open:async (name:string) => { const c = name.endsWith('-shell') ? shell : runtime;
      return {keys:async()=>[...c.keys()], match:async(k:string)=>c.has(k)?new Response(c.get(k)):undefined,
        put:async(k:string,response:Response)=>c.set(k,await response.text())};}},
    fetch:async(req:{url:string})=>{fetches.push(req.url);if(!online)throw Error('offline');return new Response('updated script');},
  });
  function get(path:string, mode:string):Promise<Response> {
    let result:Promise<Response>|undefined;
    listeners.get('fetch')!({request:{url:origin+path,method:'GET',headers:new Headers(),mode,destination:mode==='navigate'?'document':'script'},
      respondWith:(value:Promise<Response>)=>{result=value;}});
    assert.ok(result);return result;
  }
  for(const path of ['/webauthn-connector.js','/webauthn-mobile-connector.js']){
    shell.set(path,'precache copy'); runtime.set(path,'stale runtime copy');
    online=true; assert.equal(await (await get(path,'cors')).text(),'updated script');
    online=false; assert.equal(await (await get(path,'cors')).text(),'updated script');
  }
  assert.equal(fetches.length,4);
  assert.equal(await (await get('/vault','navigate')).text(),'current shell');
});

test('compatibility routes distinguish read-only empty lists, unsupported features, and unknown paths', async () => {
  const {handleAuthenticatedRoute} = await import('../src/router-authenticated');
  const {handlePublicRoute} = await import('../src/router-public');
  const origin = 'https://vault.test', env = {} as Env, user = {id:'aa',role:'user',status:'active'} as User;
  async function auth(path:string,method:string) {
    return handleAuthenticatedRoute(new Request(origin+path,{method}),env,user.id,user,path,method);
  }
  for(const path of ['/api/collections','/api/organizations','/api/policies']){
    assert.deepEqual(await (await auth(path,'GET'))!.json(),{data:[],object:'list',continuationToken:null});
    assert.equal(await auth(path,'POST'),null);
  }
  for(const path of ['/accounts/kdf','/api/accounts/request-otp','/api/two-factor/get-email','/api/accounts/delete']){
    assert.equal((await auth(path,'POST'))!.status,501);
  }
  assert.equal(await auth('/api/unknown','GET'),null);
  for(const path of ['/api/config','/config']){
    const res = await handlePublicRoute(new Request(origin+path), env, path, 'GET', async()=>null);
    const config = await res!.json();
    assert.equal(config.environment.api,origin+'/api'); assert.equal(config.environment.identity,origin+'/identity');
    assert.equal(config.environment.notifications,origin+'/notifications'); assert.equal(config.featureStates['web-push'],false);
  }
  const mail='/identity/accounts/register/send-verification-email';
  assert.equal((await handlePublicRoute(new Request(origin+mail,{method:'POST'}),env,mail,'POST',async()=>null))!.status,501);
});
