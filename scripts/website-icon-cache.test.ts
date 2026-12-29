import assert from 'node:assert/strict';
import test from 'node:test';
import { handlePublicRoute } from '../src/router-public';
import type { Env } from '../src/types';

test('validated website icons are cached by normalized host after rate limiting', async (ctx) => {
  const cachedResponses = new Map<string, Response>();
  const cache = {
    match: async (request: Request) => cachedResponses.get(request.url)?.clone(),
    put: async (request: Request, response: Response) => {
      cachedResponses.set(request.url, response.clone());
    },
  } as unknown as Cache;
  const originalCaches = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', {
    configurable: true,
    value: { default: cache },
  });
  const originalFetch = globalThis.fetch;
  let upstreamRequests = 0;
  let upstreamStatus: 200 | 404 = 200;
  globalThis.fetch = async () => {
    upstreamRequests += 1;
    if (upstreamStatus === 404) return new Response(null, { status: 404 });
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
  const requestIcon = (path: string) => {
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
      executionContext
    );
  };

  const first = await requestIcon('/icons/example.test/icon.png');
  assert.equal(first?.status, 200);
  await Promise.all(scheduledWrites);
  const second = await requestIcon('/icons/EXAMPLE.TEST./icon.png');
  assert.equal(second?.status, 200);
  assert.equal(upstreamRequests, 1);

  upstreamStatus = 404;
  const missing = await requestIcon('/icons/example.test/icon.png?fallback=404');
  assert.equal(missing?.status, 404);
  assert.equal(missing?.headers.get('Cache-Control'), 'public, max-age=300');
  await Promise.all(scheduledWrites);
  const cachedMissing = await requestIcon('/icons/EXAMPLE.TEST./icon.png?fallback=404');
  assert.equal(cachedMissing?.status, 404);
  assert.equal(upstreamRequests, 3);

  const defaultFallback = await requestIcon('/icons/example.test/icon.png');
  assert.equal(defaultFallback?.status, 200);
  assert.equal(upstreamRequests, 3);
  assert.equal(rateLimitChecks, 5);
});
