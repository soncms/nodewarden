import { Env } from './types';
import { NotificationsHub } from './durable/notifications-hub';
import { BackupTransferRunner } from './durable/backup-transfer-runner';
import { handleRequest } from './router';
import { StorageService } from './services/storage';
import { ensurePushInstallationCredentials } from './services/push-relay';
import { applyCors, jsonResponse } from './utils/response';
import { runScheduledBackupIfDue } from './handlers/backup';
import { drainAccountBlobDeletes } from './services/account-blob-cleanup';
import {
  isBackendRequestPath,
  isWebVaultHidden,
  webVaultNotFoundResponse,
} from './web-vault-visibility';

// Scope process-local readiness to the actual binding. A redeployed or
// replaced binding must never inherit another database's schema or push state.
const readyDatabases = new WeakSet<D1Database>();
const pendingDatabases = new WeakMap<D1Database, Promise<void>>();
const scheduledPush = new WeakSet<D1Database>();

const DATABASE_INITIALIZATION_TIMEOUT_MS = 30_000;

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timeout: ReturnType<typeof setTimeout>;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timeout = setTimeout(() => reject(new Error('Database initialization timed out')), timeoutMs);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timeout));
}

function schedulePushInstallationInitialization(env: Env, ctx: ExecutionContext): void {
  if (scheduledPush.has(env.DB)) return;
  scheduledPush.add(env.DB);
  ctx.waitUntil(
    ensurePushInstallationCredentials(env.DB).catch((error: unknown) => {
      console.error('Failed to initialize push installation credentials:', error);
    })
  );
}

function normalizeRequestUrl(request: Request): Request {
  const url = new URL(request.url);
  const normalizedPathname = url.pathname.length <= 1 ? url.pathname : url.pathname.replace(/\/+$/, '');
  if (normalizedPathname === url.pathname) return request;

  url.pathname = normalizedPathname;
  return new Request(url.toString(), request);
}

function addSearchIndexHeaders(request: Request, response: Response): Response {
  const url = new URL(request.url);
  const contentType = String(response.headers.get('Content-Type') || '').toLowerCase();
  const shouldNoIndex =
    url.pathname === '/robots.txt' ||
    contentType.includes('text/html');

  if (!shouldNoIndex) return response;

  const headers = new Headers(response.headers);
  headers.set('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function maybeServeAsset(request: Request, env: Env): Promise<Response | null> {
  if (!env.ASSETS) return null;
  if (request.method !== 'GET' && request.method !== 'HEAD') return null;
  const url = new URL(request.url);
  if (isBackendRequestPath(url.pathname)) return null;

  const response = await env.ASSETS.fetch(request);
  return addSearchIndexHeaders(request, response);
}

async function ensureDatabaseInitialized(env: Env): Promise<void> {
  const db = env.DB;
  if (readyDatabases.has(db)) return;
  const pending = pendingDatabases.get(db);
  if (pending) return pending;
  const attempt = withTimeout(new StorageService(db).initializeDatabase(), DATABASE_INITIALIZATION_TIMEOUT_MS)
    .then(() => { readyDatabases.add(db); })
    .finally(() => { pendingDatabases.delete(db); });
  pendingDatabases.set(db, attempt);
  return attempt;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const normalizedRequest = normalizeRequestUrl(request);
    const requestPath = new URL(normalizedRequest.url).pathname;

    if (isWebVaultHidden(env) && !isBackendRequestPath(requestPath)) {
      return webVaultNotFoundResponse(normalizedRequest);
    }

    // A preflight only needs the origin policy, not a schema probe or push setup.
    if (normalizedRequest.method === 'OPTIONS') {
      return applyCors(normalizedRequest, new Response(null, { status: 204 }), env);
    }

    const assetResponse = await maybeServeAsset(normalizedRequest, env);
    if (assetResponse) {
      return applyCors(normalizedRequest, assetResponse, env);
    }

    const resp = await handleRequest(normalizedRequest, env, ctx, async () => {
      try {
        await ensureDatabaseInitialized(env);
      } catch (error) {
        console.error('Failed to initialize database:', error);
        return jsonResponse({
          error: 'Database not initialized',
          error_description: 'Database initialization failed. Check server logs for details.',
          ErrorModel: { Message: 'Service temporarily unavailable', Object: 'error' },
        }, 500);
      }
      schedulePushInstallationInitialization(env, ctx);
      return null;
    });
    return applyCors(normalizedRequest, resp, env);
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    void controller;
    try {
      await ensureDatabaseInitialized(env);
    } catch (error) {
      console.error('Skipping scheduled backup because DB init failed:', error);
      return;
    }
    schedulePushInstallationInitialization(env, ctx);
    ctx.waitUntil(drainAccountBlobDeletes(env).catch(() => {
      console.error('Scheduled account file cleanup failed. Pending deletes will be retried.');
    }));
    ctx.waitUntil(runScheduledBackupIfDue(env).catch((error) => {
      console.error('Scheduled backup failed:', error);
    }));
  },
};

export { NotificationsHub };
export { BackupTransferRunner };
