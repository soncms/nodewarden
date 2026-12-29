import assert from 'node:assert/strict';
import test from 'node:test';
import { handlePublicRoute } from '../src/router-public';
import type { Env } from '../src/types';

test('validated website icons are cached by normalized host after rate limiting', async (ctx) => {
  const cachedResponses = new Map<string, { response: Response; expiresAt: number }>();
  const cache = {
    match: async (request: Request) => {
      const cached = cachedResponses.get(request.url);
      if (!cached) return undefined;
      if (cached.expiresAt <= Date.now()) {
        cachedResponses.delete(request.url);
        return undefined;
      }
      return cached.response.clone();
    },
    put: async (request: Request, response: Response) => {
      const cacheControl = response.headers.get('Cache-Control') || '';
      if (/\bno-store\b/i.test(cacheControl)) return;
      const maxAge = /(?:^|,)\s*max-age=(\d+)/i.exec(cacheControl);
      if (!maxAge) return;
      cachedResponses.set(request.url, {
        response: response.clone(),
        expiresAt: Date.now() + Number(maxAge[1]) * 1000,
      });
    },
  } as unknown as Cache;
  const originalCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', {
    configurable: true,
    value: { default: cache },
  });
  const originalFetch = globalThis.fetch;
  let upstreamRequests = 0;
  let upstreamStatus: 200 | 404 | 500 = 200;
  const upstreamCacheOptions: Array<RequestInit['cf']> = [];
  globalThis.fetch = async (_input, init) => {
    upstreamRequests += 1;
    upstreamCacheOptions.push((init as RequestInit | undefined)?.cf);
    if (upstreamStatus !== 200) return new Response(null, { status: upstreamStatus });
    return new Response(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), {
      headers: { 'Content-Type': 'image/png' },
    });
  };
  ctx.after(() => {
    globalThis.fetch = originalFetch;
    if (originalCaches) {
      Object.defineProperty(globalThis, 'caches', originalCaches);
    } else {
      Reflect.deleteProperty(globalThis, 'caches');
    }
  });

  const scheduledWrites: Promise<unknown>[] = [];
  const executionContext = {
    waitUntil: (promise: Promise<unknown>) => scheduledWrites.push(promise),
  } as ExecutionContext;
  let rateLimitChecks = 0;
  const requestIcon = (path: string, context: ExecutionContext | undefined = executionContext) => {
    const request = new Request(`https://vault.example.test${path}`);
    return handlePublicRoute(
      request,
      { DB: {} } as unknown as Env,
      new URL(request.url).pathname,
      'GET',
      async () => {
        rateLimitChecks += 1;
        return null;
      },
      context
    );
  };

  upstreamStatus = 500;
  const first = await requestIcon('/icons/example.test/icon.png');
  assert.equal(first?.status, 200);
  assert.equal(first?.headers.get('Cache-Control'), 'no-store');
  assert.equal(cachedResponses.size, 0);

  upstreamStatus = 200;
  const recovered = await requestIcon('/icons/EXAMPLE.TEST./icon.png');
  assert.equal(recovered?.status, 200);
  assert.equal(recovered?.headers.get('Content-Type'), 'image/png');
  assert.equal(recovered?.headers.get('Cache-Control'), 'public, max-age=604800, immutable');
  await Promise.all(scheduledWrites);
  const second = await requestIcon('/icons/EXAMPLE.TEST./icon.png');
  assert.equal(second?.status, 200);
  assert.equal(upstreamRequests, 3);

  upstreamStatus = 404;
  const missing = await requestIcon('/icons/example.test/icon.png?fallback=404');
  assert.equal(missing?.status, 404);
  assert.equal(missing?.headers.get('Cache-Control'), 'public, max-age=300');
  await Promise.all(scheduledWrites);
  const cachedMissing = await requestIcon('/icons/EXAMPLE.TEST./icon.png?fallback=404');
  assert.equal(cachedMissing?.status, 404);
  assert.equal(upstreamRequests, 5);

  const defaultFallback = await requestIcon('/icons/example.test/icon.png');
  assert.equal(defaultFallback?.status, 200);
  assert.equal(upstreamRequests, 5);

  upstreamStatus = 200;
  const withoutContext = await requestIcon('/icons/no-context.example/icon.png', undefined);
  assert.equal(withoutContext?.status, 200);
  const synchronousCacheHit = await requestIcon('/icons/no-context.example/icon.png', undefined);
  assert.equal(synchronousCacheHit?.status, 200);
  assert.equal(upstreamRequests, 6);

  const invalidHost = await requestIcon('/icons/%2Fprivate/icon.png');
  assert.equal(invalidHost?.status, 200);
  assert.equal(invalidHost?.headers.get('Cache-Control'), 'no-store');
  assert.equal(cachedResponses.size, 3);
  assert.equal(rateLimitChecks, 9);
  assert.deepEqual(upstreamCacheOptions, Array.from({ length: 6 }, () => ({
    cacheEverything: true,
    cacheTtlByStatus: {
      '200-299': 604800,
      '300-403': -1,
      '404': 300,
      '405-599': -1,
    },
  })));
});
