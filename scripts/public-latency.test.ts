import assert from 'node:assert/strict';
import test from 'node:test';
import { setImmediate as turn } from 'node:timers/promises';
import worker from '../src/index';
import { STORAGE_SCHEMA_VERSION } from '../src/services/storage';
import type { Env } from '../src/types';

function installCaches(t: { after(fn: () => void): void }) {
  const old = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  const entries = new Map<string, Response>();
  const cache = {
    match: async (key: Request) => entries.get(key.url)?.clone(),
    put: async (key: Request, value: Response) => { entries.set(key.url, value.clone()); },
  };
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: { default: cache, open: async () => cache } });
  t.after(() => { if (old) Object.defineProperty(globalThis, 'caches', old); else Reflect.deleteProperty(globalThis, 'caches'); });
}
function req(path: string, withIp = true) {
  return new Request('https://vault.example.test' + path, { headers: withIp ? { 'CF-Connecting-IP': '192.0.2.42' } : {} });
}
function currentBinding() {
  const counts = { batches: 0, reads: 0 };
  const d1 = {
    batch: async () => {
      counts.batches++;
      return [{ results: [] }, { results: [{ schema_version: STORAGE_SCHEMA_VERSION, required_table_count: 5 }] }];
    },
    prepare: () => {
      const stmt = { bind: () => stmt, first: async () => { counts.reads++; return { id: 'synthetic', key: 'synthetic' }; } };
      return stmt;
    },
  };
  return { env: { DB: d1, JWT_SECRET: 'synthetic-'.repeat(6) } as unknown as Env, counts };
}

test('cold public discovery and icons need zero D1 or push setup, without skipping the public limiter', async t => {
  installCaches(t);
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(Uint8Array.of(1,2,3), { headers: { 'Content-Type': 'image/png' } }));
  const { env, counts } = currentBinding();
  const scheduled: Promise<unknown>[] = [];
  const ctx = {waitUntil: (p: Promise<unknown>) => scheduled.push(p)} as ExecutionContext;
  const paths = ['/config', '/api/config', '/api/version', '/fill-assist/manifest.json', '/fill-assist/forms.v1.json',
    '/v1/assetlinks:check', '/api/v1/assetlinks:check', '/.well-known/appspecific/com.chrome.devtools.json'];
  for (const path of paths) assert.equal((await worker.fetch(req(path),env,ctx)).status, 200, path);
  assert.equal(scheduled.length, 0, 'no discovery background work');
  assert.equal((await worker.fetch(req('/icons/example.test/icon.png',false),env,ctx)).status,403);
  assert.equal(fetch.mock.callCount(),0);
  assert.equal((await worker.fetch(req('/icons/example.test/icon.png'),env,ctx)).status,200);
  await Promise.all(scheduled);
  assert.equal(scheduled.length,1, 'one icon-cache write');
  assert.equal((await worker.fetch(req('/icons/example.test/icon.png'),env,ctx)).status,200);
  assert.equal(fetch.mock.callCount(),1);
  assert.deepEqual(counts,{ batches:0, reads:0 });
});

test('stateful startup shares one probe per binding without leaking readiness to a second binding', async () => {
  const a = currentBinding(), b = currentBinding();
  for (const binding of [a,b]) {
    const pending: Promise<unknown>[] = [];
    const ctx = {waitUntil: (p: Promise<unknown>) => pending.push(p)} as ExecutionContext;
    const responses = await Promise.all(Array.from({length:4}, () => worker.fetch(req('/api/sync'),binding.env,ctx)));
    assert.ok(responses.every(r => r.status === 401));
    await Promise.all(pending);
    assert.deepEqual(binding.counts,{batches:1,reads:1});
    assert.equal(pending.length,1);
    await worker.fetch(req('/api/sync'),binding.env,ctx);
    assert.equal(binding.counts.batches,1);
  }
});

test('an icon provider has a single 2.5s deadline covering headers AND body', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  installCaches(t);
  let upstream = 0, cancelled = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    if (++upstream === 1) {
      await new Promise(resolve => setTimeout(resolve,2000));
      return new Response(new ReadableStream({ cancel() { cancelled++; } }), {headers:{'Content-Type':'image/png'}});
    }
    return new Response(Uint8Array.of(4,5,6), {headers:{'Content-Type':'image/png'}});
  });
  const {env}=currentBinding();
  const pending: Promise<unknown>[]=[];
  const ctx={waitUntil:(p:Promise<unknown>)=>pending.push(p)} as ExecutionContext;
  const loading=worker.fetch(req('/icons/slow.test/icon.png'),env,ctx);
  await turn(); assert.equal(upstream,1);
  t.mock.timers.tick(2000); await turn(); assert.equal(upstream,1);
  t.mock.timers.tick(500); await turn(); assert.equal(upstream,2); assert.equal(cancelled,1);
  const response=await loading;
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()),Uint8Array.of(4,5,6));
  await Promise.all(pending);
});
