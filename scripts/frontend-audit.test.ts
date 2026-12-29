import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAuthedFetch } from '../webapp/src/lib/api/auth';
import { getCachedVaultCoreSnapshot, invalidateVaultCoreSyncSnapshot, loadVaultCoreSyncSnapshot, savePatchedVaultCoreSnapshot } from '../webapp/src/lib/api/vault-sync';
import { auxiliaryRouteData } from '../webapp/src/lib/route-data';
import { createTotpClock } from '../webapp/src/lib/totp-clock';
import { calcTotpNow } from '../webapp/src/lib/crypto';
import type { SessionState } from '../webapp/src/lib/types';

test('TOTP clock preserves 200 countdown ticks, rollover, backwards time and a nondefault period', async () => {
  const raw = 'otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=40&digits=8';
  let calls = 0;
  const clock = createTotpClock(raw, (...args) => { calls++; return calcTotpNow(...args); });
  for (let second = 0; second < 200; second++) {
    assert.deepEqual(await clock(second * 1000), await calcTotpNow(raw, second * 1000));
  }
  assert.equal(calls, 5);
  assert.deepEqual(await clock(42000), await calcTotpNow(raw, 42000));
  assert.equal(calls, 6);
  assert.equal(await createTotpClock('')(0), null);
});

const signedIn = (): SessionState => ({
  email: 'operator@example.invalid', authMode: 'token', accessToken: 'session-A',
  refreshToken: 'refresh-A', symEncKey: 'fixture-key', symMacKey: 'fixture-mac',
});

test('ambiguous network failure or server error never replays a write', async (t) => {
  const session = signedIn();
  const request = createAuthedFetch(() => session, () => assert.fail('unexpected session change'));
  let calls = 0;
  const fake = t.mock.method(globalThis, 'fetch', async () => {
    calls++; return new Response(null, { status: 503 });
  });
  assert.equal((await request('/api/ciphers', { method: 'POST', body: '{}' })).status, 503);
  fake.mock.mockImplementation(async () => { calls++; throw new TypeError('Network error'); });
  await assert.rejects(request('/api/folders', { method: 'PUT' }), /Network error/);
  assert.equal(calls, 2);
});

test('transient read error still retries successfully', async (t) => {
  const old = globalThis.window;
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { setTimeout: (cb: () => void) => cb() } });
  try {
    let calls = 0;
    t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: ++calls === 1 ? 503 : 200 }));
    assert.equal((await createAuthedFetch(signedIn, () => {})('/api/folders')).status, 200);
    assert.equal(calls, 2);
  } finally {
    if (old === undefined) Reflect.deleteProperty(globalThis, 'window');
    else Object.defineProperty(globalThis, 'window', { configurable: true, value: old });
  }
});

for (const change of ['lock', 'logout', 'switch'] as const) {
  test('late refresh does not restore or overwrite session after ' + change, async (t) => {
    let current: SessionState | null = signedIn();
    let finish!: (value: Response) => void;
    let started!: () => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const refreshing = new Promise<void>((resolve) => { started = resolve; });
    let calls = 0;
    t.mock.method(globalThis, 'fetch', async (url: string) => {
      calls++;
      if (url === '/identity/connect/token') { started(); return pending; }
      return new Response(null, { status: 401 });
    });
    const request = createAuthedFetch(() => current, () => assert.fail('session changed by stale request'));
    const response = request('/api/sync');
    await refreshing;
    if (change === 'lock') current = { ...current, symEncKey: undefined, symMacKey: undefined };
    if (change === 'logout') current = null;
    if (change === 'switch') current = { ...current!, email: 'second@example.invalid' };
    finish(Response.json({ access_token: 'late', refresh_token: 'stale' }));
    await assert.rejects(response, { name: 'AbortError' });
    assert.equal(calls, 2);
  });
}

test('warm sync does not load a serialized vault on matching revision; disk remains offline fallback', async () => {
  const snapshot = { ciphers: [], folders: [{ id: 'test', name: 'encrypted fixture' }], sends: [] };
  const record = { snapshot, revisionStamp: 125, cacheKey: 'offline' };
  let reads = 0;
  function request(result: unknown) {
    const req = { result, onsuccess: null as (() => void) | null };
    queueMicrotask(() => req.onsuccess?.());
    return req;
  }
  const old = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: {
    open: () => request({ transaction: () => ({ objectStore: () => ({
      get: (key: string) => { reads++; return request(key === 'offline' ? record : key === 'verified' ? { ...record, fullSyncVerified: true } : undefined); }, put: () => request(undefined), delete: () => request(undefined),
    }) }) }),
  } });
  try {
    const urls: string[] = [];
    await loadVaultCoreSyncSnapshot(async url => {
      urls.push(url); return Response.json(url.endsWith('revision-date') ? 125 : snapshot);
    }, 'warm');
    assert.deepEqual(urls, ['/api/accounts/revision-date', '/api/sync?excludeDomains=true']);
    const coldReads = reads;
    const warm = await loadVaultCoreSyncSnapshot(async (url) => {
      assert.equal(url, '/api/accounts/revision-date'); return Response.json(125);
    }, 'warm');
    assert.deepEqual(warm, snapshot);
    assert.equal(reads, coldReads);
    const cacheOnly = await loadVaultCoreSyncSnapshot(async () => { throw new Error('unavailable'); }, 'offline');
    assert.deepEqual(cacheOnly, snapshot);
    assert.equal(reads, coldReads + 1);
    const verified = await loadVaultCoreSyncSnapshot(async url => {
      assert.equal(url, '/api/accounts/revision-date'); return Response.json(125);
    }, 'verified');
    assert.deepEqual(verified, snapshot);
    // A pre-upgrade partial snapshot can carry exactly the current revision;
    // it stays usable offline, but on reconnect must not hide a second device.
    const fresh = { ...snapshot, folders: [...snapshot.folders, { id: 'other', name: 'encrypted' }] };
    const reconnect: string[] = [];
    assert.deepEqual(await loadVaultCoreSyncSnapshot(async url => {
      reconnect.push(url); return Response.json(url.endsWith('revision-date') ? 125 : fresh);
    }, 'offline'), fresh);
    assert.deepEqual(reconnect, ['/api/accounts/revision-date', '/api/sync?excludeDomains=true']);
  } finally {
    if (old) Object.defineProperty(globalThis, 'indexedDB', old);
    else Reflect.deleteProperty(globalThis, 'indexedDB');
  }
});

test('lazy fingerprint dictionary preserves the pre-change Bitwarden phrase and shares generator word order', async () => {
  const { getFingerprintPhrase } = await import('../webapp/src/lib/api/auth-requests');
  const { EFFLongWordList } = await import('../webapp/src/lib/fingerprint-wordlist');
  const generator = await import('../webapp/src/lib/eff-word-list');
  assert.strictEqual(generator.EFFLongWordList, EFFLongWordList);
  assert.equal(await getFingerprintPhrase('Reader@Example.Invalid', Uint8Array.of(1, 2, 3, 4, 5)), 'pleat-feisty-return-cage-groovy');
});

test('patches stay usable offline but cannot certify a concurrent change on another device', async () => {
  const snapshot = (name: string) => ({ ciphers: [], folders: [{ id: name, name }], sends: [] });
  const patched = snapshot('local'), both = { ...patched, folders: [...patched.folders, ...snapshot('other').folders] };
  await savePatchedVaultCoreSnapshot('two-device', patched);
  assert.deepEqual(await loadVaultCoreSyncSnapshot(async () => { throw Error('offline'); }, 'two-device'), patched);
  const urls: string[] = [];
  const fetch = async (url: string) => {
    urls.push(url);
    return Response.json(url.endsWith('revision-date') ? 2 : both);
  };
  assert.deepEqual(await loadVaultCoreSyncSnapshot(fetch, 'two-device'), both);
  assert.deepEqual(await loadVaultCoreSyncSnapshot(fetch, 'two-device'), both);
  assert.deepEqual(urls, ['/api/accounts/revision-date', '/api/sync?excludeDomains=true', '/api/accounts/revision-date']);
});

for (const supersedingChange of ['local mutation', 'logout', 'logout and login'] as const) {
  test('an in-flight full sync cannot overwrite a ' + supersedingChange, async () => {
    const key = 'inflight-' + supersedingChange;
    const { promise: pending, resolve: finish } = Promise.withResolvers<Response>();
    const { promise: fetching, resolve: started } = Promise.withResolvers<void>();
    const newer = { ciphers: [], folders: [{ id: 'new', name: 'fixture' }], sends: [] };
    const both = { ...newer, folders: [...newer.folders, { id: 'remote', name: 'other device' }] };
    let syncs = 0;
    const load = loadVaultCoreSyncSnapshot(async (url) => {
      if (url.endsWith('revision-date')) return Response.json(syncs + 1);
      if (++syncs > 1) return Response.json(both);
      started(); return pending;
    }, key);
    await fetching;
    if (supersedingChange !== 'local mutation') await invalidateVaultCoreSyncSnapshot(key);
    if (supersedingChange !== 'logout') await savePatchedVaultCoreSnapshot(key, newer);
    finish(Response.json({ ciphers: [], folders: [], sends: [] }));
    if (supersedingChange === 'local mutation') {
      assert.deepEqual(await load, both);
      assert.deepEqual(await getCachedVaultCoreSnapshot(key), both);
      assert.equal(syncs, 2);
    } else {
      await assert.rejects(load, { name: 'AbortError' });
      assert.deepEqual(await getCachedVaultCoreSnapshot(key), supersedingChange === 'logout' ? null : newer);
      assert.equal(syncs, 1);
    }
  });
}

test('a malformed HTTP 200 does not replace offline contents; a session abort cannot fall back to disk', async () => {
  const key = 'malformed';
  const cached = { ciphers: [], folders: [{ id: 'existing', name: 'encrypted' }], sends: [] };
  await savePatchedVaultCoreSnapshot(key, cached);
  assert.deepEqual(await loadVaultCoreSyncSnapshot(async url => Response.json(url.endsWith('revision-date') ? 3 : { error: 'wrong response' }), key), cached);
  assert.deepEqual(await getCachedVaultCoreSnapshot(key), cached);
  await assert.rejects(loadVaultCoreSyncSnapshot(async () => { throw new DOMException('logged out', 'AbortError'); }, key), { name: 'AbortError' });
});

test('only consumer routes enable their auxiliary queries; admin access and both device links remain intact', () => {
  for (const route of ['/vault','/vault/totp','/settings','/sends','/generator','/security/password-health','/logs','/backup','/help','/tools/import']) {
    assert.deepEqual(Object.values(auxiliaryRouteData(route, true)), [false, false, false, false]);
  }
  for (const [route, flag] of [
    ['/settings/account','account'], ['/settings/security/device-management','devices'],
    ['/security/devices','devices'], ['/settings/domain-rules','domains'], ['/admin','admin'],
  ] as const) {
    const flags = auxiliaryRouteData(route, true);
    assert.equal(flags[flag], true); assert.equal(Object.values(flags).filter(Boolean).length, 1);
  }
  assert.equal(auxiliaryRouteData('/admin', false).admin, false);
});
