import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { ensurePushInstallationCredentials } from '../src/services/push-relay';
import { createSqliteD1 } from './helpers/sqlite-d1';

test('concurrent push credential fallbacks on one binding share a registration', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec('CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT)');
  const { db } = createSqliteD1(sqlite);
  const mock = ctx.mock.method(globalThis, 'fetch', async (input: RequestInfo | URL) => {
    assert.equal(String(input), 'https://api.bitwarden.com/installations');
    return Response.json({ id:'synthetic-installation', key:'synthetic-key' });
  });
  const results = await Promise.all([ensurePushInstallationCredentials(db), ensurePushInstallationCredentials(db)]);
  assert.equal(mock.mock.callCount(),1);
  assert.deepEqual(results,[{id:'synthetic-installation',key:'synthetic-key'}, {id:'synthetic-installation',key:'synthetic-key'}]);
  assert.deepEqual(await ensurePushInstallationCredentials(db),results[0]);
  assert.equal(mock.mock.callCount(),1);
});

test('two isolates repairing a partial push config converge on one intact pair', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec("CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT); INSERT INTO config VALUES('push.installation.id', 'stale-part')");
  const first = createSqliteD1(sqlite).db, second = createSqliteD1(sqlite).db;
  let release!: () => void;
  const bothStarted = new Promise<void>(resolve => { release = resolve; });
  let requests = 0;
  ctx.mock.method(globalThis, 'fetch', async () => {
    const n = ++requests;
    if (requests === 2) release();
    await bothStarted;
    return Response.json({ id: 'i'+n, key: 'k'+n });
  });
  const [a,b] = await Promise.all([ensurePushInstallationCredentials(first),ensurePushInstallationCredentials(second)]);
  assert.equal(requests,2);
  assert.ok(a && /^i[12]$/.test(a.id) && a.key === 'k'+a.id.slice(1)); assert.deepEqual(a,b);
  assert.deepEqual(await ensurePushInstallationCredentials(second),a);
  assert.equal(requests,2);
});
