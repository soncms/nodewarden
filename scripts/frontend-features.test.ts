import { test } from 'node:test';
import assert from 'node:assert/strict';
import { completeLogin } from '../webapp/src/lib/app-auth';
import { deriveLoginHashLocally } from '../webapp/src/lib/api/auth';
import { clearOfflineUnlockRecord, unlockOfflineVault } from '../webapp/src/lib/offline-auth';
import { bytesToBase64, encryptBw, hkdfExpand } from '../webapp/src/lib/crypto';
import { accessPublicSend, buildSendShareKey, createSend, decryptPublicSend, updateSend } from '../webapp/src/lib/api/send';
import { indexDuplicateGroups, sortDuplicateGroupMembers } from '../webapp/src/lib/duplicate-groups';
import { buildCipherDuplicateSignatures, cipherTypeKey, createEmptyDraft, draftFromCipher, isCipherVisibleInArchive, isCipherVisibleInNormalVault, isCipherVisibleInTrash } from '../webapp/src/components/vault/vault-page-helpers';
import { defaultGeneratorSettings, generateValue, normalizeGeneratorSettings } from '../webapp/src/lib/password-generator';
import { generateSshKey } from '../webapp/src/lib/ssh-key-generator';
import { computeSshFingerprint } from '../webapp/src/lib/ssh';
import { AVAILABLE_LOCALES, getLocale, setLocale, t } from '../webapp/src/lib/i18n';
import type { Cipher, SessionState, Send, SendDraft } from '../webapp/src/lib/types';

function replaceGlobal(key: string, value: unknown): () => void {
  const previous = Object.getOwnPropertyDescriptor(globalThis, key);
  Object.defineProperty(globalThis, key, { value, configurable: true });
  return () => {
    if (previous) Object.defineProperty(globalThis, key, previous);
    else Reflect.deleteProperty(globalThis, key);
  };
}

test('password login completion and offline unlock use fixture keys with no profile round trip', async (ctx) => {
  const memory = new Map<string, string>();
  const restore = replaceGlobal('localStorage', { getItem: (k: string) => memory.get(k) || null, setItem: (k: string, v: string) => memory.set(k, v), removeItem: (k: string) => memory.delete(k) });
  const fetch = ctx.mock.method(globalThis, 'fetch', () => { throw Error('unexpected network request'); });
  try {
    const email = 'fixture@example.invalid', password = ' synthetic fixture ';
    const derived = await deriveLoginHashLocally(email, password, 1000), keys = crypto.getRandomValues(new Uint8Array(64));
    const wrapped = await encryptBw(keys, await hkdfExpand(derived.masterKey, 'enc', 32), await hkdfExpand(derived.masterKey, 'mac', 32));
    const login = await completeLogin({ access_token: 'fixture-token', refresh_token: 'fixture-refresh', Key: wrapped }, '  FIXTURE@EXAMPLE.INVALID ', derived.masterKey, 1000);
    assert.equal(login.session.symEncKey, bytesToBase64(keys.slice(0, 32)));
    const locked = { ...login.session, symEncKey: undefined, symMacKey: undefined };
    const unlocked = await unlockOfflineVault(locked, login.profile, password);
    assert.equal(unlocked.session.symMacKey, login.session.symMacKey);
    assert.equal(unlocked.session.accessToken, undefined);
    assert.equal(unlocked.session.refreshToken, undefined);
    await assert.rejects(unlockOfflineVault(locked, login.profile, 'wrong fixture'));
    clearOfflineUnlockRecord();
    await assert.rejects(unlockOfflineVault(locked, login.profile, password), /not available/);
    assert.equal(fetch.mock.callCount(), 0);
  } finally { restore(); }
});

test('Send text and password keep exact whitespace; protected settings survive a normal edit and clear only on request', async (ctx) => {
  const session: SessionState = { authMode: 'token', email: 'fixture@example.invalid', accessToken: 'fixture', symEncKey: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))), symMacKey: bytesToBase64(crypto.getRandomValues(new Uint8Array(32))) };
  const draft: SendDraft = { type:'text', name:'Fixture', notes:'', file:null, text:'  first line\nlast line  ', deletionDays:'1', expirationDays:'', maxAccessCount:'', password:' pass ', disabled:false };
  let wire: Record<string, any> = {};
  const transport = async (_url: string, init?: RequestInit) => {
    wire = JSON.parse(String(init?.body));
    return Response.json({ ...wire, id: 'fixture-send', accessId: 'fixture-access' });
  };
  const send = await createSend(transport, session, draft);
  const passwordDigest = wire.password;
  const shareKey = await buildSendShareKey(send.key!, session.symEncKey!, session.symMacKey!);
  assert.equal((await decryptPublicSend(send, shareKey) as Send).decText, draft.text);
  ctx.mock.method(globalThis, 'fetch', async (_url: string, init?: RequestInit) => {
    assert.equal(JSON.parse(String(init?.body)).passwordHash, passwordDigest);
    return Response.json(send);
  });
  await accessPublicSend(send.accessId, shareKey, draft.password);
  const native = { ...send, text: { ...send.text, hidden: true } };
  await updateSend(transport, session, native, { ...draft, password:'', hasPassword:true });
  assert.equal(wire.text.hidden, true);
  assert.equal('password' in wire, false);
  assert.equal('hideEmail' in wire, false);
  await updateSend(transport, session, native, { ...draft, password:'', hasPassword:false });
  assert.equal(wire.password, '');
});

test('exact duplicates refuse unknown file contents, distinct passkeys, and undecryptable data', () => {
  const login: Cipher = { id:'a', type:1, decName:'login', login:{ decUsername:'user', decPassword:'secret' } };
  assert.deepEqual(buildCipherDuplicateSignatures(login, 'exact'), buildCipherDuplicateSignatures({ ...login, id:'b' }, 'exact'));
  for (const extra of [{ attachments:[{ id:'file1', size:'8' }] }, { login:{ ...login.login, fido2Credentials:[{ creationDate:'2020-01-01', credentialId:'key-1' }] } }, { unresolved:true }]) {
    assert.deepEqual(buildCipherDuplicateSignatures({ ...login, ...extra }, 'exact'), []);
  }
  assert.notDeepEqual(buildCipherDuplicateSignatures(login, 'exact'), buildCipherDuplicateSignatures({ ...login, login:{ ...login.login, autofillOnPageLoad:true } }, 'exact'));
  for (const mode of ['login-site', 'login-credentials', 'password'] as const)
    assert.deepEqual(buildCipherDuplicateSignatures({ ...login, unresolved:true }, mode), []);
});

test('group ordering preserves the first shared signature, search subset ordering and distinct group indices', () => {
  const signatures = new Map([['p',['z','a']],['q',['a']],['r',['z']],['s',['z']],['unique',['x']]]);
  const groups = indexDuplicateGroups(signatures);
  assert.deepEqual([...groups], [['p',0],['q',0],['r',1],['s',1]]);
  const names = new Map([['p','C'],['q','B'],['r','Z'],['s','A']]);
  const sort = (ids: string[]) => sortDuplicateGroupMembers(ids.map(id => ({id})), groups, id => names.get(id)!, new Intl.Collator('en')).map(row => row.id);
  assert.deepEqual(sort(['p','q','r','s']), ['s','r','q','p']);
  assert.deepEqual(sort(['r','q','p']), ['q','p','r']);
  assert.equal(indexDuplicateGroups(new Map(Array.from({length:100},(_,i)=>[String(i), [String(i >> 1)]]))).size, 100);
});

test('all eight vault types open a matching editor; archived, trashed and visible filters are disjoint', () => {
  for (const [index, type] of ['login','note','card','identity','ssh','bank','license','passport'].entries()) {
    const cipher: Cipher = { id: String(index), type:index+1, decName:'fixture' };
    assert.equal(cipherTypeKey(cipher.type), type);
    assert.equal(createEmptyDraft(cipher.type).type, cipher.type);
    assert.equal(draftFromCipher(cipher).name, 'fixture');
    const bits = (row: Cipher) => [isCipherVisibleInNormalVault(row), isCipherVisibleInArchive(row), isCipherVisibleInTrash(row)];
    assert.deepEqual(bits(cipher), [true,false,false]);
    assert.deepEqual(bits({ ...cipher, archivedDate:'now' }), [false,true,false]);
    assert.deepEqual(bits({ ...cipher, archivedDate:'then', deletedDate:'now' }), [false,false,true]);
  }
});

test('generator modes respect format and length; both SSH formats yield matching public fingerprints', async () => {
  const opts = normalizeGeneratorSettings({ password:{ length:22 }, passphrase:{ words:4 }, pin:{length:5}, email:{type:'plusAddressed',email:'test@example.invalid'} });
  assert.equal(generateValue(opts).length, 22);
  assert.equal(generateValue({ ...opts, mode:'passphrase' }).split('-').length, 4);
  assert.match(generateValue({ ...opts, mode:'pin' }), /^\d{5}$/);
  assert.ok(generateValue({ ...opts, mode:'username' }).length);
  assert.match(generateValue({ ...opts, mode:'email' }), /^test\+.+@example\.invalid$/);
  for (const type of ['rsa','ed25519'] as const) {
    const generated = await generateSshKey({ ...defaultGeneratorSettings.sshKey, type, rsaLength:2048, comment:'synthetic' });
    assert.match(generated.privateKey, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
    assert.equal(generated.fingerprint, await computeSshFingerprint(generated.publicKey));
  }
});

test('all shipped locales load a real translation and Arabic toggles document direction', async () => {
  const element = { lang:'', dir:'' };
  const restore = replaceGlobal('document', { documentElement:element });
  const prev = getLocale();
  try {
    for (const { value } of AVAILABLE_LOCALES) {
      await setLocale(value);
      assert.equal(element.lang, value);
      assert.equal(element.dir, value === 'ar' ? 'rtl' : 'ltr');
      assert.notEqual(t('txt_settings'), 'txt_settings');
    }
  } finally { await setLocale(prev); restore(); }
});
