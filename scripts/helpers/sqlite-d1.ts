import type { D1Database, D1PreparedStatement, D1Result } from '@cloudflare/workers-types';
import type { DatabaseSync } from 'node:sqlite';

type SqliteInput = null | number | bigint | string | NodeJS.ArrayBufferView;

export function createSqliteD1(database: DatabaseSync): { db: D1Database; batchCalls: () => number } {
  const batchExecutors = new WeakMap<object, () => Promise<unknown>>();
  let batchCallCount = 0;

  function prepare(sql: string): D1PreparedStatement {
    let bindings: SqliteInput[] = [];
    const statement = {
      bind(...values: SqliteInput[]) {
        bindings = values;
        return statement;
      },
      run: async () => ({
        meta: { changes: Number(database.prepare(sql).run(...bindings).changes) },
      }),
      first: async <T = unknown>() => {
        const row = database.prepare(sql).get(...bindings);
        return (row as T | undefined) ?? null;
      },
      all: async <T = unknown>() => ({
        results: database.prepare(sql).all(...bindings) as T[],
      }),
    };

    batchExecutors.set(statement, async () => {
      if (sql.trimStart().toUpperCase().startsWith('SELECT')) {
        return statement.all();
      }
      return statement.run();
    });

    return statement as unknown as D1PreparedStatement;
  }

  const db = {
    prepare,
    batch: async (statements: D1PreparedStatement[]) => {
      batchCallCount += 1;
      const results: unknown[] = [];
      for (const statement of statements) {
        const execute = batchExecutors.get(statement);
        if (!execute) throw new Error('Statement was not prepared by this test database');
        results.push(await execute());
      }
      return results as D1Result[];
    },
  } as unknown as D1Database;

  return { db, batchCalls: () => batchCallCount };
}
