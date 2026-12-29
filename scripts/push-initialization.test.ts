import assert from 'node:assert/strict';
import test from 'node:test';
import { ensurePushInstallationCredentials } from '../src/services/push-relay';

test('concurrent push credential fallbacks share a single installation registration', async (ctx) => {
  let registrationRequests = 0;
  const writes: string[] = [];
  const db = {
    prepare: (sql: string) => {
      let bindings: unknown[] = [];
      const statement = {
        bind: (...values: unknown[]) => {
          bindings = values;
          return statement;
        },
        first: async () => null,
        run: async () => {
          writes.push(`${sql}:${String(bindings[0])}`);
          return { meta: { changes: 1 } };
        },
      };
      return statement;
    },
  } as unknown as D1Database;
  const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'fetch');
  Object.defineProperty(globalThis, 'fetch', {
    configurable: true,
    value: async (input: RequestInfo | URL) => {
      assert.equal(String(input), 'https://api.bitwarden.com/installations');
      registrationRequests += 1;
      return Response.json({ id: 'synthetic-installation', key: 'synthetic-key' });
    },
  });
  ctx.after(() => {
    if (fetchDescriptor) Object.defineProperty(globalThis, 'fetch', fetchDescriptor);
    else Reflect.deleteProperty(globalThis, 'fetch');
  });

  const credentials = await Promise.all([
    ensurePushInstallationCredentials(db),
    ensurePushInstallationCredentials(db),
  ]);

  assert.deepEqual(credentials, [
    { id: 'synthetic-installation', key: 'synthetic-key' },
    { id: 'synthetic-installation', key: 'synthetic-key' },
  ]);
  assert.equal(registrationRequests, 1);
  assert.equal(writes.length, 2);
});
