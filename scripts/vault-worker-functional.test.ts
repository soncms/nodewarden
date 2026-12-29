import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCipheriv, createHmac } from 'node:crypto';
import { decryptSendsInWorker } from '../webapp/src/lib/vault-worker';
import { decryptBw, decryptBwFileData } from '../webapp/src/lib/crypto';
import { inspectVaultPasswordSecurity } from '../webapp/src/lib/password-security';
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
