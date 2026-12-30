import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCipheriv, createHmac } from 'node:crypto';
import { decryptSendsInWorker } from '../webapp/src/lib/vault-worker';
import { decryptBw, decryptBwFileData } from '../webapp/src/lib/crypto';
import { inspectVaultPasswordSecurity, sha1Password } from '../webapp/src/lib/password-security';
import { clearPasswordSecurityCache, forgetPasswordSecurity, getPasswordSecurityState, setSecurityFilter, subscribePasswordSecurityState, syncPasswordSecurity, watchDailyPasswordSecurity } from '../webapp/src/lib/password-security-cache';
import { defaultGeneratorSettings, generatePassword } from '../webapp/src/lib/password-generator';
import { generateSshKey } from '../webapp/src/lib/ssh-key-generator';
import { computeSshFingerprint } from '../webapp/src/lib/ssh';
import type { Cipher } from '../webapp/src/lib/types';

test('failed worker transport settles all its jobs and cannot affect a replacement', { timeout: 2000 }, async () => {
  const instances: Stub[] = [];
  class Stub extends EventTarget {
    lastId = 0; terminated = false; refuse = false;
    constructor() { super(); instances.push(this); }
    postMessage(msg: {id: number}) {
      this.lastId = msg.id;
      if (this.refuse) throw new DOMException('bad fixture', 'DataCloneError');
    }
    terminate() { this.terminated = true; }
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, 'Worker');
  Object.defineProperty(globalThis, 'Worker', {value: Stub, configurable: true});
  const job = () => decryptSendsInWorker({sends: [], symEncKeyB64: '', symMacKeyB64: '', origin: 'https://fixture.invalid'});
  try {
    for (const reason of ['messageerror', 'unreadable']) {
      const a = job(), b = job();
      const first = instances.at(-1)!;
      first.dispatchEvent(reason === 'unreadable' ? new MessageEvent('message', {data: {unreadable:true}}) : new Event(reason));
      await Promise.all([assert.rejects(a, /worker failed/), assert.rejects(b, /worker failed/)]);
      assert.equal(first.terminated, true);
      const c = job(), fresh = instances.at(-1)!;
      assert.notEqual(fresh, first);
      first.dispatchEvent(new Event('error'));
      fresh.dispatchEvent(new MessageEvent('message', {data: {id:fresh.lastId, ok:true, result:[]}}));
      assert.deepEqual(await c, []);
      fresh.refuse = true;
      await assert.rejects(job(), {name:'DataCloneError'});
      fresh.refuse = false;
    }
  } finally {
    instances.at(-1)?.dispatchEvent(new Event('error'));
    if (original) Object.defineProperty(globalThis, 'Worker', original);
    else Reflect.deleteProperty(globalThis, 'Worker');
  }
});

test('type-2 text and binary envelopes interoperate with independent Node crypto serialization', async () => {
  const enc = Buffer.alloc(32, 0x22), mac = Buffer.alloc(32, 0x44), iv = Buffer.alloc(16, 0x88);
  for (const plain of [Buffer.alloc(0), Buffer.from('Mục thử 🔐'), Buffer.from([0, 255, 17, 128])]) {
    const cipher = createCipheriv('aes-256-cbc', enc, iv);
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = createHmac('sha256', mac).update(iv).update(ct).digest();
    const text = '2.' + [iv, ct, tag].map(x => x.toString('base64')).join('|');
    const file = Buffer.concat([Buffer.from([2]), iv, tag, ct]);
    assert.deepEqual(Buffer.from(await decryptBw(text, enc, mac)), plain);
    assert.deepEqual(Buffer.from(await decryptBwFileData(file, enc, mac)), plain);
  }
});

test('health scan: one local digest per unique password, per-item rules and progress intact', async t => {
  const digest = t.mock.method(crypto.subtle, 'digest');
  const ciphers = Array.from({length: 80}, (_, i) => ({
    id: String(i), type: 1, login: {decPassword: i < 40 ? 'Demo-River-489!Quartz' : 'Demo-Apple-839!Quartz', decUsername: i === 0 ? 'river' : ''},
  })) as Cipher[];
  const progress: number[] = []; let calls = 0;
  const report = await inspectVaultPasswordSecurity(ciphers, n => progress.push(n), async () => {
    calls++; return new Response('');
  });
  assert.equal(digest.mock.calls.length, 2);
  assert.equal(calls, 2);
  assert.equal(report.eligibleCount, 80);
  assert.equal(report.reusedCount, 80);
  assert.equal(report.weakCount, 1);
  assert.equal(progress.at(-1), 80);
  assert.ok(report.items.every(i => i.reusedCount === 40));
});

function waitForHealthReport() {
  return new Promise<void>(resolve => {
    const unsubscribe = subscribePasswordSecurityState(() => {
      if (getPasswordSecurityState('account').scanning) return;
      unsubscribe();
      resolve();
    });
  });
}

const login = (id: string, decPassword: string): Cipher => ({ id, type: 1, login: { decPassword } });

test('daily checks survive unlock, reconcile trash and restore, roll over at midnight and allow manual refresh', { timeout: 5000 }, async t => {
  const store = new Map<string, string>();
  let tick!: () => void;
  const win = Object.assign(new EventTarget(), { setInterval(fn: () => void) { tick = fn; return 1; }, clearInterval() {} });
  const storage = { getItem: (k: string) => store.get(k), setItem: (k: string, v: string) => store.set(k, v), removeItem: (k: string) => store.delete(k) };
  for (const [key, value] of Object.entries({ localStorage: storage, window: win, document: new EventTarget() })) {
    const old = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { value, configurable: true });
    t.after(() => { if (old) Object.defineProperty(globalThis, key, old); else Reflect.deleteProperty(globalThis, key); });
  }
  t.after(clearPasswordSecurityCache);
  let now = new Date(2026, 11, 30, 23, 59).getTime();
  t.mock.method(Date, 'now', () => now);
  const requests = t.mock.method(globalThis, 'fetch', async () => new Response(''));
  const key = Buffer.alloc(32, 7).toString('base64');
  const items = [login('a', 'fixture-password!'), login('b', 'fixture-password!')];
  const refresh = async (rows: Cipher[], manual = false) => {
    syncPasswordSecurity('account', rows, manual, key);
    await waitForHealthReport();
  };
  await refresh(items);
  assert.equal(requests.mock.callCount(), 1);
  assert.equal(getPasswordSecurityState('account').report?.reusedCount, 2);
  const saved = [...store.values()][0];
  assert.match(saved, /^2\./);
  assert.ok(!saved.includes('fixture-password!') && !saved.includes(await sha1Password('fixture-password!')));
  clearPasswordSecurityCache();
  const stop = watchDailyPasswordSecurity('account', key, items);
  await waitForHealthReport();
  assert.equal(requests.mock.callCount(), 1);
  await refresh([items[0], { ...items[1], deletedDate: new Date().toISOString() }]);
  assert.equal(getPasswordSecurityState('account').report?.reusedCount, 0);
  await refresh(items);
  assert.equal(getPasswordSecurityState('account').report?.reusedCount, 2);
  tick();
  assert.equal(requests.mock.callCount(), 1);
  now += 60_000;
  tick();
  await waitForHealthReport();
  assert.equal(requests.mock.callCount(), 2);
  await refresh(items, true);
  assert.equal(requests.mock.callCount(), 3);
  stop();
  forgetPasswordSecurity('account');
  assert.equal(store.size, 0);
  assert.equal(getPasswordSecurityState('account').report, null);
});

test('health report survives navigation and only requests new passwords, including reuse changes', { timeout: 3000 }, async t => {
  t.after(clearPasswordSecurityCache);
  const exposed = await sha1Password('example-long-password');
  const requests = t.mock.method(globalThis, 'fetch', async () => new Response(`${exposed.slice(5)}:11`));
  const original = [login('a', 'pw'), login('b', 'pw'), login('c', 'example-long-password')];
  syncPasswordSecurity('account', original);
  assert.equal(getPasswordSecurityState('account').report, null);
  syncPasswordSecurity('account', original, true);
  await waitForHealthReport();
  assert.equal(requests.mock.callCount(), 2);
  setSecurityFilter('weak');
  syncPasswordSecurity('account', original.map(c => ({ ...c, revisionDate: 'changed' })));
  await waitForHealthReport();
  assert.equal(requests.mock.callCount(), 2);
  assert.equal(getPasswordSecurityState('account').report?.reusedCount, 2);
  const changed = [login('a', 'Totally-New!Key99'), original[1], original[2]];
  syncPasswordSecurity('account', changed);
  await waitForHealthReport();
  const result = getPasswordSecurityState('account');
  assert.equal(result.filter, 'weak');
  assert.equal(result.report?.reusedCount, 0);
  assert.equal(result.report?.weakCount, 1);
  assert.equal(result.report?.exposedCount, 1);
  assert.equal(requests.mock.callCount(), 3);
  syncPasswordSecurity('account', changed, true);
  await waitForHealthReport();
  assert.equal(requests.mock.callCount(), 6);
  syncPasswordSecurity('other', changed);
  assert.equal(getPasswordSecurityState('other').report, null);
  assert.equal(getPasswordSecurityState('account').report, null);
});

test('editing during a scan shares pending requests and an unavailable lookup never clears the warning', { timeout: 3000 }, async t => {
  t.after(clearPasswordSecurityCache);
  const first = await sha1Password('weak');
  const stable = await sha1Password('unchanged-here!');
  const started = Promise.withResolvers<void>();
  const waiting = Promise.withResolvers<Response>();
  const old = Promise.withResolvers<Response>();
  let calls = 0;
  const requests = t.mock.method(globalThis, 'fetch', async url => {
    if (++calls === 2) started.resolve();
    if (String(url).endsWith(first.slice(0, 5))) return old.promise;
    if (String(url).endsWith(stable.slice(0, 5))) return waiting.promise;
    return new Response('', { status: 503 });
  });
  const other = login('b', 'unchanged-here!');
  syncPasswordSecurity('account', [login('a', 'weak'), other], true);
  await started.promise;
  const finished = waitForHealthReport();
  syncPasswordSecurity('account', [login('a', 'Changed!2026-strong'), other]);
  waiting.resolve(new Response(''));
  await finished;
  old.resolve(new Response(`${first.slice(5)}:88`));
  await new Promise(resolve => setImmediate(resolve));
  const report = getPasswordSecurityState('account').report!;
  assert.equal(requests.mock.callCount(), 3);
  assert.equal(report.exposedCount, 0);
  assert.equal(report.unavailableCount, 1);
  assert.deepEqual(report.items.map(item => item.cipherId), ['a']);
  assert.equal(report.items[0].pending, false);
});

test('weak logins are actionable before remote checks finish and locking cancels outstanding checks', { timeout: 3000 }, async t => {
  t.after(clearPasswordSecurityCache);
  let started!: () => void;
  const ready = new Promise<void>(resolve => { started = resolve; });
  let signal: AbortSignal | undefined;
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    signal = init.signal;
    started();
    return new Promise<Response>((_, reject) => signal!.addEventListener('abort', () => reject(signal!.reason)));
  });
  syncPasswordSecurity('account', [login('a', 'short')], true);
  await ready;
  const partial = getPasswordSecurityState('account');
  assert.equal(partial.scanning, true);
  assert.equal(partial.report?.items[0].pending, true);
  assert.equal(partial.report?.weakCount, 1);
  assert.equal(partial.report?.unavailableCount, 0);
  clearPasswordSecurityCache();
  assert.equal(signal?.aborted, true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(getPasswordSecurityState('account').report, null);
});

test('password fallback continues excluding ambiguous characters with every class disabled', t => {
  // Index 11 would select the excluded lowercase L from the unfiltered alphabet.
  t.mock.method(crypto, 'getRandomValues', (buffer: Uint32Array) => buffer.fill(11));
  const result = generatePassword({...defaultGeneratorSettings.password, uppercase:false, lowercase:false,
    numbers:false, special:false, avoidAmbiguous:true});
  assert.match(result, /^[a-z]{16}$/);
  assert.doesNotMatch(result, /[lo]/);
});

for (const type of ['ed25519','rsa'] as const) {
  test('ssh-keygen reads exported ' + type + ' material with normalized UTF-8 comment', async t => {
    if (spawnSync('ssh-keygen', ['-?']).error?.code === 'ENOENT') return t.skip('OpenSSH CLI unavailable');
    const key = await generateSshKey({type, rsaLength:2048, comment:' audit\nTiếng Việt '});
    const path = await mkdtemp(join(tmpdir(), 'nodewarden-ssh-fixture-'));
    try {
      if (process.platform === 'win32') {
        // Windows ignores POSIX mode bits. Restrict inheritance before writing the fixture.
        const acl = spawnSync('icacls', [path, '/inheritance:r', '/grant:r', `${process.env.USERDOMAIN}\\${process.env.USERNAME}:(OI)(CI)F`], {encoding:'utf8'});
        assert.equal(acl.status, 0, acl.stderr);
      }
      const keyfile = join(path, 'disposable');
      await writeFile(keyfile, key.privateKey, {mode: 0o600});
      const pub = spawnSync('ssh-keygen', ['-y', '-P', '', '-f', keyfile], {encoding:'utf8'});
      assert.equal(pub.status, 0, pub.stderr);
      assert.equal(pub.stdout.trim(), key.publicKey);
      assert.equal(await computeSshFingerprint(key.publicKey), key.fingerprint);
      const fingerprint = spawnSync('ssh-keygen', ['-lf', keyfile], {encoding:'utf8'});
      assert.equal(fingerprint.status, 0, fingerprint.stderr);
      assert.equal(fingerprint.stdout.trim().split(/\s+/)[1], key.fingerprint);
    } finally { await rm(path, {recursive:true, force:true}); }
  });
}
