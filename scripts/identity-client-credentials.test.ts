import assert from 'node:assert/strict';
import test from 'node:test';
import { handleToken } from '../src/handlers/identity';
import { AuthService } from '../src/services/auth';
import { RateLimitService } from '../src/services/ratelimit';
import { StorageService } from '../src/services/storage';
import type { Env, User } from '../src/types';

test('client credentials tokens use API scope without issuing refresh tokens', async (ctx) => {
  const user = {
    id: 'cli-test-user',
    email: 'cli@example.test',
    status: 'active',
    apiKey: 'synthetic-api-secret',
    key: 'wrapped-user-key',
    privateKey: null,
    publicKey: null,
    kdfType: 0,
    kdfIterations: 600000,
  } as User;
  const env = {
    DB: {},
  } as Env;
  ctx.mock.method(StorageService.prototype, 'getUserById', async () => user);
  ctx.mock.method(StorageService.prototype, 'createAuditLog', async () => {});
  ctx.mock.method(RateLimitService.prototype, 'checkLoginAttempt', async () => ({ allowed: true }));
  ctx.mock.method(RateLimitService.prototype, 'clearLoginAttempts', async () => {});
  ctx.mock.method(AuthService.prototype, 'generateAccessToken', async () => 'synthetic-access-token');
  const generateRefreshToken = ctx.mock.method(
    AuthService.prototype,
    'generateRefreshToken',
    async () => 'unexpected-refresh-token'
  );
  ctx.mock.method(Math, 'random', () => 1);

  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: `user.${user.id}`,
    client_secret: 'synthetic-api-secret',
    scope: 'api',
  });
  const response = await handleToken(new Request('https://vault.example.test/identity/connect/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'CF-Connecting-IP': '192.0.2.10',
    },
    body: form,
  }), env);

  assert.equal(response.status, 200);
  const token = await response.json() as Record<string, unknown>;
  assert.equal(token.scope, 'api');
  assert.equal(token.access_token, 'synthetic-access-token');
  assert.equal(Object.hasOwn(token, 'refresh_token'), false);
  assert.equal(generateRefreshToken.mock.callCount(), 0);

  const webSessionResponse = await handleToken(new Request('https://vault.example.test/identity/connect/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'CF-Connecting-IP': '192.0.2.10',
      'X-NodeWarden-Web-Session': '1',
    },
    body: form,
  }), env);
  assert.equal(webSessionResponse.status, 200);
  const webSessionToken = await webSessionResponse.json() as Record<string, unknown>;
  assert.equal(webSessionToken.web_session, true);
  assert.equal(webSessionToken.scope, 'api');
  assert.equal(Object.hasOwn(webSessionToken, 'refresh_token'), false);
  assert.match(webSessionResponse.headers.get('Set-Cookie') || '', /nodewarden_web_refresh/);
  assert.equal(generateRefreshToken.mock.callCount(), 1);
});
