import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import { LIMITS } from '../src/config/limits';
import { handleNotificationsNegotiate } from '../src/handlers/notifications';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Env } from '../src/types';
import {
  createAttachmentUploadToken, createFileDownloadToken, createJWT, createSendAccessToken,
  createSendFileDownloadToken, createSendFileUploadToken, verifyAttachmentUploadToken, verifyFileDownloadToken,
  verifyJWT, verifySendAccessToken, verifySendFileDownloadToken, verifySendFileUploadToken,
} from '../src/utils/jwt';
import { createSqliteD1 } from './helpers/sqlite-d1';

test('access checks current account and device in one query, including notifications', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  await new StorageService(db).initializeDatabase();
  sqlite.exec(`
    INSERT INTO users(id, email, master_password_hash, key, kdf_type, kdf_iterations,
                      security_stamp, created_at, updated_at)
      VALUES ('u','user@example.test','fixture','fixture',0,600000,'stamp','now','now');
    INSERT INTO devices(user_id, device_identifier, name, type, session_stamp, created_at, updated_at)
      VALUES ('u','d','device',0,'device-stamp','now','now');
  `);
  const env = {
    DB: db, JWT_SECRET: 'private-regression-test-fixture',
    NOTIFICATIONS_HUB: {
      idFromName: () => 'u',
      get: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
  } as unknown as Env;
  const claims = { sub: 'u', email: 'user@example.test', name: null, sstamp: 'stamp' };
  const unbound = 'Bearer ' + await createJWT(claims, env.JWT_SECRET);
  const bound = 'Bearer ' + await createJWT({ ...claims, did: 'd', dstamp: 'device-stamp' }, env.JWT_SECRET);
  const auth = new AuthService(env);
  const sql = ctx.mock.method(db, 'prepare');
  const negotiate = () => handleNotificationsNegotiate(new Request('https://vault.example.test/notifications/hub/negotiate', {
    method: 'POST', headers: { Authorization: bound },
  }), env);

  assert.equal((await negotiate()).status, 200);
  assert.equal(sql.mock.callCount(), 1);
  sqlite.exec("UPDATE devices SET session_stamp = 'new-device-stamp' WHERE user_id = 'u'");
  assert.equal((await negotiate()).status, 401);
  assert.equal(sql.mock.callCount(), 2);
  assert.equal((await auth.verifyAccessTokenWithUser(unbound))?.user.role, 'user');
  sqlite.exec("UPDATE users SET role = 'admin' WHERE id = 'u'");
  assert.equal((await auth.verifyAccessTokenWithUser(unbound))?.user.role, 'admin');
  sqlite.exec("UPDATE users SET status = 'banned' WHERE id = 'u'");
  assert.equal(await auth.verifyAccessTokenWithUser(unbound), null);
  sqlite.exec("UPDATE users SET status = 'active', security_stamp = 'rotated' WHERE id = 'u'");
  assert.equal(await auth.verifyAccessTokenWithUser(unbound), null);
});

test('strict budgets consume exactly one D1 statement per request after setup', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  const budget = new RateLimitService(db);
  let now = 120_000;
  ctx.mock.method(Date, 'now', () => now);
  ctx.mock.method(Math, 'random', () => 1);
  await budget.consumeStrictBudgetWithWindow('warm-up', 1, 60);
  const sql = ctx.mock.method(db, 'prepare');
  const results = await Promise.all(Array.from({ length: 8 }, () => budget.consumeStrictBudgetWithWindow('fixture', 3, 60)));
  assert.equal(sql.mock.callCount(), 8);
  assert.deepEqual(results.filter((r) => r.allowed).map((r) => r.remaining).sort(), [0, 1, 2]);
  assert.ok(results.filter((r) => !r.allowed).every((r) => r.retryAfterSeconds === 60));
  now += 60_000;
  assert.deepEqual(await budget.consumeStrictBudgetWithWindow('fixture', 3, 60), { allowed: true, remaining: 2 });
});

test('failed-login counter locks at threshold, resets expired windows without deleting a newer attempt', async (ctx) => {
  const sqlite = new DatabaseSync(':memory:');
  ctx.after(() => sqlite.close());
  const { db } = createSqliteD1(sqlite);
  const service = new RateLimitService(db);
  let now = 500_000;
  ctx.mock.method(Date, 'now', () => now);
  ctx.mock.method(Math, 'random', () => 1);
  const key = 'fixture-ip';
  const { loginMaxAttempts: max, loginLockoutMinutes } = LIMITS.rateLimit;
  const ttl = loginLockoutMinutes * 60;
  await service.checkLoginAttempt(key);
  const sql = ctx.mock.method(db, 'prepare');
  const failures = await Promise.all(Array.from({ length: max }, () => service.recordFailedLogin(key)));
  assert.equal(sql.mock.callCount(), max);
  assert.equal(failures.filter((r) => r.locked).length, 1);
  assert.equal((await service.checkLoginAttempt(key)).allowed, false);
  now += 1_000;
  assert.deepEqual(await service.recordFailedLogin(key), { locked: true, retryAfterSeconds: ttl - 1 });
  now += (ttl - 1) * 1000;
  assert.deepEqual(await service.checkLoginAttempt(key), { allowed: true, remainingAttempts: max });
  assert.deepEqual(await service.recordFailedLogin(key), { locked: false });
  assert.deepEqual(await service.checkLoginAttempt(key), { allowed: true, remainingAttempts: max - 1 });
  await service.clearLoginAttempts(key);
  assert.deepEqual(await service.checkLoginAttempt(key), { allowed: true, remainingAttempts: max });
});

test('issued access, upload, download and Send tickets expire at their exact deadline', async (ctx) => {
  let now = 1_000_000;
  ctx.mock.method(Date, 'now', () => now);
  const secret = 'private-regression-test-fixture';
  const access = await createJWT({ sub: 'u', sstamp: 's', email: 'a@example.test', name: null }, secret, 60);
  const tickets = [
    [await createFileDownloadToken('c', 'a', secret), verifyFileDownloadToken, LIMITS.auth.fileDownloadTokenTtlSeconds],
    [await createAttachmentUploadToken('u', 'c', 'a', secret), verifyAttachmentUploadToken, LIMITS.auth.fileDownloadTokenTtlSeconds],
    [await createSendFileDownloadToken('s', 'f', secret), verifySendFileDownloadToken, LIMITS.auth.fileDownloadTokenTtlSeconds],
    [await createSendFileUploadToken('u', 's', 'f', secret), verifySendFileUploadToken, LIMITS.auth.fileDownloadTokenTtlSeconds],
    [await createSendAccessToken('s', secret), verifySendAccessToken, LIMITS.auth.sendAccessTokenTtlSeconds],
    [access, verifyJWT, 60],
  ] as const;
  for (const [ticket, verify, ttl] of tickets) {
    now = 1_000_000 + ttl * 1000 - 1;
    assert.ok(await verify(ticket, secret));
    now++;
    assert.equal(await verify(ticket, secret), null);
  }
});
