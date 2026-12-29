import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { handleRecoverTwoFactor } from '../src/handlers/accounts';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Device, Env, User } from '../src/types';

const recoveryCode = 'ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567';

for (const entry of ['account recovery', 'recovery-code login'] as const) {
  test(`${entry} revokes remembered devices for the recovering account only`, async (ctx) => {
    const sqlite = new DatabaseSync(':memory:');
    ctx.after(() => sqlite.close());
    sqlite.exec(`
      CREATE TABLE users(id TEXT PRIMARY KEY, status TEXT, master_password_hash TEXT, security_stamp TEXT, updated_at TEXT,
        totp_recovery_code TEXT, totp_secret TEXT, yubikey_key1 TEXT, yubikey_key2 TEXT, yubikey_key3 TEXT,
        yubikey_key4 TEXT, yubikey_key5 TEXT, yubikey_nfc INTEGER, name TEXT);
      CREATE TABLE webauthn_credentials(id TEXT PRIMARY KEY, user_id TEXT, purpose TEXT, credential_id TEXT, updated_at TEXT);
      CREATE TABLE refresh_tokens(user_id TEXT, token TEXT);
      INSERT INTO webauthn_credentials VALUES
        ('1','owner','login','cred1','now'), ('2','owner','twoFactor','cred2','now'), ('3','other','twoFactor','cred3','now');
      INSERT INTO refresh_tokens VALUES ('owner','r-a'), ('other','r-c');
      CREATE TABLE trusted_two_factor_device_tokens(token TEXT, user_id TEXT, device_identifier TEXT, expires_at INTEGER);
      INSERT INTO trusted_two_factor_device_tokens VALUES
        ('token-a', 'owner', 'device-a', 9999999999999),
        ('token-b', 'owner', 'device-b', 9999999999999),
        ('token-c', 'other', 'device-a', 9999999999999);
    `);
    const { db } = createSqliteD1(sqlite);
    const env = { DB: db } as unknown as Env;
    sqlite.prepare(`INSERT INTO users(id, status, master_password_hash, security_stamp, totp_recovery_code, updated_at, name)
      VALUES ('owner', 'active', 'stored-test-verifier', 'before-recovery', ?, 'now', 'preserve-name')`).run(recoveryCode);
    const user = {
      id: 'owner', email: 'owner@example.test', status: 'active', securityStamp: 'before-recovery', updatedAt: 'now',
      masterPasswordHash: 'stored-test-verifier', totpSecret: 'JBSWY3DPEHPK3PXP', totpRecoveryCode: recoveryCode,
    } as User;
    ctx.mock.method(StorageService.prototype, 'getUser', async () => user);
    ctx.mock.method(StorageService.prototype, 'getAccountPasskeyCredentialsByUserId', async () => []);
    ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
    ctx.mock.method(StorageService.prototype, 'getConfigValue', async () => null);
    ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
    ctx.mock.method(RateLimitService.prototype, 'recordFailedLogin', async () => ({ locked: false }));
    ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
    ctx.mock.method(AuthService.prototype, 'verifyPassword', async () => true);
    ctx.mock.method(AuthService.prototype, 'upgradePasswordVerifier', async () => {});
    ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'access-token');
    ctx.mock.method(AuthService.prototype, 'generateRefreshToken', async () => 'refresh-token');

    const login = entry === 'recovery-code login';
    const device = { deviceIdentifier: 'device-a', sessionStamp: 'device-session' } as Device;
    ctx.mock.method(StorageService.prototype, 'getDevice', async () => device);
    ctx.mock.method(StorageService.prototype, 'upsertDevice', async () => {});
    const rememberDevice = ctx.mock.method(StorageService.prototype, 'saveTrustedTwoFactorDeviceToken', async () => {});
    const handler = login ? handleToken : handleRecoverTwoFactor;
    const path = login ? '/identity/connect/token' : '/api/two-factor/recover';
    const submit = (code: string) => handler(new Request(`http://localhost${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(login ? {
        grant_type: 'password', client_id: 'mobile', username: user.email, password: 'test-verifier',
        twoFactorProvider: '8', twoFactorToken: code, twoFactorRemember: '1', deviceIdentifier: device.deviceIdentifier,
      } : { email: user.email, masterPasswordHash: 'test-verifier', recoveryCode: code }),
    }), env);
    const tokens = () => sqlite.prepare('SELECT token FROM trusted_two_factor_device_tokens ORDER BY token').all().map((row) => row.token);

    assert.equal((await submit('WRONG')).status, 400);
    assert.deepEqual(tokens(), ['token-a', 'token-b', 'token-c']);
    // Simulate an account update committed while the request was verifying credentials.
    sqlite.exec("UPDATE users SET security_stamp = 'new-state', name = 'concurrent edit' WHERE id = 'owner'");
    assert.equal((await submit(recoveryCode)).status, 400);
    assert.deepEqual(tokens(), ['token-a', 'token-b', 'token-c']);
    assert.equal(sqlite.prepare('SELECT count(*) AS n FROM webauthn_credentials').get()?.n, 3);
    assert.equal(sqlite.prepare('SELECT count(*) AS n FROM refresh_tokens').get()?.n, 2);
    assert.equal(sqlite.prepare("SELECT security_stamp AS s FROM users WHERE id = 'owner'").get()?.s, 'new-state');
    // Retry against the fresh state. The recovery should touch only factor fields.
    user.securityStamp = 'new-state';
    const response = await submit(recoveryCode);
    assert.equal(response.status, 200);
    assert.deepEqual(tokens(), ['token-c']);
    assert.notEqual(user.securityStamp, 'new-state');
    assert.equal(sqlite.prepare("SELECT name FROM users WHERE id = 'owner'").get()?.name, 'concurrent edit');
    assert.deepEqual(sqlite.prepare('SELECT credential_id FROM webauthn_credentials ORDER BY id').all().map(r => r.credential_id), ['cred1', 'cred3']);
    assert.deepEqual(sqlite.prepare('SELECT token FROM refresh_tokens').all().map(r => r.token), ['r-c']);
    assert.equal(user.totpSecret, null);
    assert.equal(rememberDevice.mock.callCount(), 0);
    if (login) {
      const token = await response.json() as { refresh_token?: string; scope?: string; TwoFactorToken?: string };
      assert.equal(token.refresh_token, 'refresh-token');
      assert.equal(token.scope, 'api offline_access');
      assert.equal(Object.hasOwn(token, 'TwoFactorToken'), false);
    }
  });
}
