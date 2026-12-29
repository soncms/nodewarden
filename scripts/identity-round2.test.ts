import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import test, { type TestContext } from 'node:test';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { AuthService } from '../src/services/auth';
import { StorageService } from '../src/services/storage';
import { handleToken } from '../src/handlers/identity';
import { handleDisableTwoFactorProvider, handleRegister, handleUpdateProfile } from '../src/handlers/accounts';
import { consumeAccountPasskeyChallenge, ensureAccountPasskeySchema } from '../src/services/storage-account-passkey-repo';
import type { Env } from '../src/types';

function makeFixture(ctx: TestContext) {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  sqlite.exec(readFileSync(new URL('../migrations/0001_init.sql', import.meta.url), 'utf8'));
  sqlite.exec(`INSERT INTO users(id,email,master_password_hash,key,kdf_type,kdf_iterations,security_stamp,created_at,updated_at)
    VALUES ('u','u@example.test','proof','wrapped',0,600000,'s','2026-01-01','2026-01-01')`);
  const { db, batchCalls } = createSqliteD1(sqlite);
  return { sqlite, db, storage: new StorageService(db), batchCalls };
}

test('profile edit preserves concurrent credential edits and does not create a deleted row', async (ctx) => {
  const { sqlite, db, storage } = makeFixture(ctx);
  const env = { DB: db } as Env;
  const req = new Request('https://vault.example.test/api/accounts/profile', { method: 'PUT' });
  ctx.mock.method(req, 'json', async () => {
    sqlite.exec("UPDATE users SET api_key='rotated' WHERE id='u'");
    return { masterPasswordHint: 'fixture-hint' };
  });
  const res = await handleUpdateProfile(req, env, 'u');
  assert.equal(res.status, 200);
  const user = (await storage.getUserById('u'))!;
  assert.equal(user.apiKey, 'rotated'); assert.equal(user.masterPasswordHint, 'fixture-hint');
  sqlite.exec("DELETE FROM users WHERE id='u'");
  assert.equal(await storage.updateAccount(user, { ...user, masterPasswordHint: null }), false);
  assert.equal(await storage.getUserById('u'), null);
});

test('two password edits from the same snapshot cannot overwrite or revoke the winning session', async (ctx) => {
  const { sqlite, storage, batchCalls } = makeFixture(ctx);
  const observed = (await storage.getUserById('u'))!;
  const refresh = (id: string) => sqlite.prepare("INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES(?,'u',9999999999999)").run(id);
  refresh('old-fixture-session');
  const next = { ...observed, key: 'winner-wrapped', masterPasswordHash: 'proof-2', securityStamp: 'stamp-2' };
  assert.equal(await storage.updateAccount(observed, next, true), true);
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get(), undefined);
  refresh('new-fixture-session');
  assert.equal(await storage.updateAccount(observed, { ...next, key: 'late', securityStamp: 'stamp-3' }, true), false);
  assert.equal((await storage.getUserById('u'))?.key, 'winner-wrapped');
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get()?.token, 'new-fixture-session');
  assert.equal(batchCalls(), 2);
});

function disableProvider(db: Env['DB'], type: number) {
  return handleDisableTwoFactorProvider(new Request('https://vault.example.test/api/two-factor/disable', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type, masterPasswordHash: 'proof' }),
  }), { DB: db } as Env, 'u');
}

test('YubiKey disable guards empty slots and NFC even when no field would change', async (ctx) => {
  const { sqlite, db, storage } = makeFixture(ctx);
  sqlite.exec(`UPDATE users SET yubikey_key1='original';
    INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES('session','u',9000)`);
  const verify = ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => {
    sqlite.exec("UPDATE users SET yubikey_key5='new'");
    return true;
  });
  assert.equal((await disableProvider(db, 3)).status, 409);
  const current = (await storage.getUserById('u'))!;
  assert.equal(current.yubikeyKey1, 'original');
  assert.equal(current.yubikeyKey5, 'new');
  sqlite.exec('UPDATE users SET yubikey_key1=NULL, yubikey_key5=NULL');
  verify.mock.mockImplementation(async () => {
    sqlite.exec('UPDATE users SET yubikey_nfc=1');
    return true;
  });
  assert.equal((await disableProvider(db, 3)).status, 409);
  assert.equal((await storage.getUserById('u'))?.yubikeyNfc, true);
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get()?.token, 'session');
});

test('WebAuthn enrollment commits the recovery code, credential and session revocation together', async (ctx) => {
  const { sqlite, storage, batchCalls } = makeFixture(ctx);
  const before = (await storage.getUserById('u'))!;
  const credential = {
    id: 'record', userId: 'u', purpose: 'twoFactor' as const, name: 'fixture', publicKey: 'key',
    credentialId: 'cred', counter: 0, type: 'public-key', aaGuid: null, transports: ['usb'],
    encryptedUserKey: null, encryptedPrivateKey: null, encryptedPublicKey: null, supportsPrf: false,
    createdAt: 'now', updatedAt: 'now',
  };
  sqlite.exec(`UPDATE users SET totp_recovery_code='winner';
    INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES('session','u',9000)`);
  assert.equal(await storage.updateTwoFactor(before, { ...before, totpRecoveryCode: 'late' }, credential), false);
  const winner = (await storage.getUserById('u'))!;
  assert.equal(winner.totpRecoveryCode, 'winner');
  sqlite.exec("UPDATE users SET security_stamp='new'");
  assert.equal(await storage.updateTwoFactor(winner, winner, credential), false);
  assert.equal(await storage.getAccountPasskeyCredentialByCredentialId('cred'), null);
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get()?.token, 'session');
  sqlite.exec(`UPDATE users SET totp_recovery_code=NULL;
    CREATE TRIGGER reject_revoke BEFORE DELETE ON refresh_tokens BEGIN SELECT RAISE(ABORT, 'revoke failed'); END`);
  const observed = (await storage.getUserById('u'))!;
  const after = { ...observed, totpRecoveryCode: 'new-code' };
  await assert.rejects(storage.updateTwoFactor(observed, after, credential), /revoke failed/);
  assert.equal(await storage.getAccountPasskeyCredentialByCredentialId('cred'), null);
  assert.equal((await storage.getUserById('u'))?.totpRecoveryCode, null);
  sqlite.exec('DROP TRIGGER reject_revoke');
  assert.equal(await storage.updateTwoFactor(observed, after, credential), true);
  assert.equal((await storage.getAccountPasskeyCredentialByCredentialId('cred'))?.purpose, 'twoFactor');
  assert.equal((await storage.getUserById('u'))?.totpRecoveryCode, 'new-code');
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get(), undefined);
  assert.equal(batchCalls(), 4);
});

test('stale WebAuthn disable leaves credentials and sessions intact, retry preserves login passkeys', async (ctx) => {
  const { sqlite, db, storage } = makeFixture(ctx);
  sqlite.exec(`INSERT INTO webauthn_credentials(id,user_id,name,purpose,public_key,credential_id,counter,created_at,updated_at)
    VALUES ('a','u','key','twoFactor','key','first',0,'now','now'), ('b','u','key','twoFactor','key','second',0,'now','now'),
      ('c','u','key','login','key','login',0,'now','now');
    INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES('session','u',9000)`);
  ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => {
    sqlite.exec("UPDATE users SET master_password_hash='changed'");
    return true;
  });
  assert.equal((await disableProvider(db, 7)).status, 409);
  assert.equal(await storage.countAccountPasskeyCredentialsByUserId('u', 'twoFactor'), 2);
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get()?.token, 'session');
  assert.equal((await disableProvider(db, 7)).status, 200);
  assert.equal(await storage.countAccountPasskeyCredentialsByUserId('u', 'twoFactor'), 0);
  assert.equal(await storage.countAccountPasskeyCredentialsByUserId('u', 'login'), 1);
  assert.equal(sqlite.prepare('SELECT token FROM refresh_tokens').get(), undefined);
});

test('WebAuthn challenge consume matches account, scope and exclusive deadline in one statement', async (ctx) => {
  const { sqlite, db } = makeFixture(ctx);
  await ensureAccountPasskeySchema(db);
  sqlite.prepare("INSERT INTO webauthn_challenges(challenge_hash,scope,user_id,expires_at,created_at) VALUES(?,'CreateCredential','u',200,100)")
    .run('register-fixture');
  const statements = ctx.mock.method(db, 'prepare');
  assert.equal(await consumeAccountPasskeyChallenge(db, 'register-fixture', 'CreateCredential', null, 199), null);
  assert.equal(await consumeAccountPasskeyChallenge(db, 'register-fixture', 'CreateCredential', 'u', 200), null);
  const result = await consumeAccountPasskeyChallenge(db, 'register-fixture', 'CreateCredential', 'u', 199);
  assert.equal(result?.userId, 'u'); assert.equal(result?.usedAt, 199);
  assert.equal(await consumeAccountPasskeyChallenge(db, 'register-fixture', 'CreateCredential', 'u', 199), null);
  assert.equal(statements.mock.callCount(), 4);
});

test('approval login emits a session only if the guarded write commits', async (ctx) => {
  const { sqlite, db } = makeFixture(ctx);
  const env = { DB: db, JWT_SECRET: 'a-long-synthetic-test-signing-key' } as Env;
  const iso = new Date().toISOString();
  sqlite.prepare(`INSERT INTO auth_requests (id,user_id,type,request_device_identifier,request_device_type,
    access_code,public_key,key,approved,creation_date,response_date) VALUES('approval','u',0,'fixture',0,'proof','public','wrapped',1,?,?)`).run(iso, iso);
  ctx.mock.method(AuthService.prototype, 'performDummyPasswordWork', async () => {});
  ctx.mock.method(StorageService.prototype, 'markAuthRequestAuthenticated', async () => false);
  const access = ctx.mock.method(AuthService.prototype, 'generateAccessToken');
  const refresh = ctx.mock.method(AuthService.prototype, 'generateRefreshToken');
  const res = await handleToken(new Request('https://vault.example.test/identity/connect/token', {
    method: 'POST', headers: {'CF-Connecting-IP':'192.0.2.4','Content-Type':'application/x-www-form-urlencoded'},
    body: new URLSearchParams({grant_type:'password',username:'u@example.test',password:'proof',authRequest:'approval'}),
  }), env);
  assert.equal(res.status, 400);
  assert.equal((await res.json() as {error:string}).error, 'invalid_grant');
  assert.equal(access.mock.callCount(), 0); assert.equal(refresh.mock.callCount(), 0);
});

test('one-time approval consume checks owner, expiry and approval in D1', async (ctx) => {
  const { sqlite, storage } = makeFixture(ctx);
  const now = new Date().toISOString();
  const insert = sqlite.prepare(`INSERT INTO auth_requests(id,user_id,type,request_device_identifier,request_device_type,
    access_code,public_key,key,approved,creation_date,response_date) VALUES(?,'u',0,'d',0,'a','p','k',1,?,?)`);
  insert.run('expired', '2000-01-01T00:00:00.000Z', now); insert.run('valid', now, now);
  assert.equal(await storage.markAuthRequestAuthenticated('expired', 'u'), false);
  assert.equal(await storage.markAuthRequestAuthenticated('valid', 'other'), false);
  assert.equal(await storage.markAuthRequestAuthenticated('valid', 'u'), true);
  assert.equal(await storage.markAuthRequestAuthenticated('valid', 'u'), false);
});

test('device revoke-all changes credentials and deletes only the winning account’s data in one batch', async (ctx) => {
  const { sqlite, storage, batchCalls } = makeFixture(ctx);
  const observed = (await storage.getUserById('u'))!;
  const fixture = (id: string) => {
    sqlite.prepare("INSERT INTO devices(user_id,device_identifier,name,type,created_at,updated_at) VALUES('u',?,'d',0,'now','now')").run(id);
    sqlite.prepare("INSERT INTO refresh_tokens(token,user_id,expires_at) VALUES(?,'u',9000)").run(id);
    sqlite.prepare("INSERT INTO trusted_two_factor_device_tokens(token,user_id,device_identifier,expires_at) VALUES(?,'u',?,9000)").run(id, id);
  };
  fixture('device1');
  assert.deepEqual(await storage.clearDeviceSessions(observed, { ...observed, securityStamp: 'new1' }), {
    removedTrusted: 1, removedSessions: 1, removedDevices: 1,
  });
  fixture('device2');
  assert.equal(await storage.clearDeviceSessions(observed, { ...observed, securityStamp: 'new2' }), null);
  assert.equal(sqlite.prepare("SELECT device_identifier FROM devices").get()?.device_identifier, 'device2');
  assert.equal(sqlite.prepare("SELECT token FROM refresh_tokens").get()?.token, 'device2');
  assert.equal(sqlite.prepare("SELECT token FROM trusted_two_factor_device_tokens").get()?.token, 'device2');
  assert.equal(batchCalls(), 2);
});

test('out-of-order passkey writes cannot lower the counter; counterless devices stay usable', async (ctx) => {
  const { sqlite, storage } = makeFixture(ctx);
  sqlite.exec("INSERT INTO webauthn_credentials(id,user_id,name,purpose,public_key,credential_id,counter,created_at,updated_at) VALUES ('record','u','fixture','login','key','cred',0,'time','time')");
  const write = (count: number) => storage.updateAccountPasskeyCounter('u', 'cred', 'login', count);
  assert.equal(await write(0), true); assert.equal(await write(0), true);
  assert.equal(await write(2), true); assert.equal(await write(1), false); assert.equal(await write(2), false);
  assert.equal(await storage.updateAccountPasskeyCounter('u', 'cred', 'twoFactor', 3), false);
  assert.equal(sqlite.prepare('SELECT counter FROM webauthn_credentials').get()?.counter, 2);
  sqlite.exec('DELETE FROM webauthn_credentials');
  assert.equal(await write(3), false);
});

test('rejected registration skips password hashing; invite claiming and user creation share a batch', async (ctx) => {
  const { sqlite, db, storage, batchCalls } = makeFixture(ctx);
  const env = { DB: db, JWT_SECRET: 'a-long-synthetic-test-signing-key' } as Env;
  const hash = ctx.mock.method(AuthService.prototype, 'hashPasswordServer', async () => 'fixture-proof');
  const register = (inviteCode: string) => handleRegister(new Request('https://vault.example.test/api/accounts/register', {
    method: 'POST', body: JSON.stringify({email: 'v@example.test', key:'2.a|b', masterPasswordHash:'test',
      keys:{publicKey:'test',encryptedPrivateKey:'2.a|b'}, inviteCode}),
  }), env);
  assert.equal((await register('')).status, 403);
  assert.equal((await register('missing')).status, 403);
  assert.equal(hash.mock.callCount(), 0);
  sqlite.exec("INSERT INTO invites(code,created_by,expires_at,status,created_at,updated_at) VALUES('one','u','9999','active','2026','2026')");
  const base = (await storage.getUserById('u'))!;
  // A failed insert (duplicate email) must not claim a usable invitation.
  await assert.rejects(storage.createInvitedUser({ ...base, id:'duplicate' }, 'one'));
  assert.equal(sqlite.prepare("SELECT status FROM invites WHERE code='one'").get()?.status, 'active');
  assert.equal(await storage.createInvitedUser({ ...base, id:'v',email:'v@example.test' }, 'one'), true);
  assert.equal(await storage.createInvitedUser({ ...base, id:'w',email:'w@example.test' }, 'one'), false);
  assert.equal((await storage.getInvite('one'))?.usedBy, 'v');
  assert.equal(await storage.getUserById('w'), null);
  assert.equal(batchCalls(), 3);
});

test('remember and refresh records expire exactly at their deadline without writes on the read path', async (ctx) => {
  const { sqlite, db, storage } = makeFixture(ctx);
  let now = 100;
  ctx.mock.method(Date, 'now', () => now);
  await storage.saveTrustedTwoFactorDeviceToken('remember', 'u', 'dev', 200);
  await storage.saveRefreshToken('refresh', 'u', 200, null, null, 's', 'web', 200);
  const statements = ctx.mock.method(db, 'prepare');
  assert.equal(await storage.getTrustedTwoFactorDeviceTokenUserId('remember', 'dev'), 'u');
  assert.equal((await storage.getRefreshTokenRecord('refresh'))?.userId, 'u');
  now = 200;
  assert.equal(await storage.getTrustedTwoFactorDeviceTokenUserId('remember', 'dev'), null);
  assert.deepEqual(await storage.getTrustedDeviceTokenSummariesByUserId('u'), []);
  assert.equal(await storage.getRefreshTokenRecord('refresh'), null);
  assert.ok(statements.mock.calls.every(c => /^SELECT\b/i.test(c.arguments[0])));
  assert.equal(statements.mock.callCount(), 5);
  assert.equal(await storage.extendRefreshTokenExpiry('refresh', 1000, now), false);
  assert.equal(await storage.updateTrustedTwoFactorTokensExpiryByDevice('u', 'dev', 1000), 0);
  assert.equal(sqlite.prepare("SELECT expires_at FROM trusted_two_factor_device_tokens").get()?.expires_at, 200);
});
