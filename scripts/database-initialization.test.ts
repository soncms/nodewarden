import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index';
import { STORAGE_SCHEMA_VERSION } from '../src/services/storage';
import type { Env } from '../src/types';

test('concurrent database initialization retries after rejection and timeout', async (ctx) => {
  ctx.mock.timers.enable({ apis: ['setTimeout'] });
  ctx.mock.method(console, 'error', () => {});

  let batchCalls = 0;
  let releaseStalledProbe: (() => void) | null = null;
  const stalledProbe = new Promise<void>((resolve) => {
    releaseStalledProbe = resolve;
  });
  const db = {
    batch: async () => {
      batchCalls += 1;
      if (batchCalls === 1) throw new Error('synthetic D1 rejection');
      if (batchCalls === 2) await stalledProbe;
      return [
        { results: [] },
        { results: [{ schema_version: STORAGE_SCHEMA_VERSION, required_table_count: 5 }] },
      ];
    },
    prepare: (sql: string) => {
      const statement = {
        bind: () => statement,
        run: async () => ({ meta: { changes: 0 } }),
        first: async () => {
          if (sql.includes('SELECT value FROM config')) return new Promise<null>(() => {});
          return null;
        },
        all: async () => ({ results: [] }),
      };
      return statement;
    },
  } as unknown as Env['DB'];
  const env = { DB: db, JWT_SECRET: 'test-only-'.repeat(8) } as Env;
  const makeContext = () => {
    const pending: Promise<unknown>[] = [];
    return {
      pending,
      ctx: { waitUntil: (promise: Promise<unknown>) => pending.push(promise) } as ExecutionContext,
    };
  };
  const request = () => new Request('https://nodewarden.example/api/sync', {
    headers: { 'CF-Connecting-IP': '192.0.2.1' },
  });

  const concurrent = [makeContext(), makeContext(), makeContext()];
  const failedResponses = await Promise.all(concurrent.map(({ ctx }) => worker.fetch(request(), env, ctx)));
  assert.equal(batchCalls, 1);
  assert.ok(failedResponses.every((response) => response.status === 500));

  const stalled = makeContext();
  const stalledResponsePromise = worker.fetch(request(), env, stalled.ctx);
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(batchCalls, 2);
  ctx.mock.timers.tick(30_000);
  assert.equal((await stalledResponsePromise).status, 500);

  const recovered = makeContext();
  const recoveredResponse = await worker.fetch(request(), env, recovered.ctx);
  assert.equal(recoveredResponse.status, 401); // Ready DB; no authentication supplied.
  assert.equal(batchCalls, 3);
  assert.equal(recovered.pending.length, 1);

  releaseStalledProbe?.();
});
