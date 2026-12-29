import type { D1Database, D1PreparedStatement, D1Result } from '@cloudflare/workers-types';
import type { DatabaseSync } from 'node:sqlite';

type SqliteInput = null | number | bigint | string | NodeJS.ArrayBufferView;

export function createSqliteD1(database: DatabaseSync): { db: D1Database; batchCalls: () => number } {
  const batchExecutors = new WeakMap<object, () => unknown>();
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

    batchExecutors.set(statement, () => {
      if (sql.trimStart().toUpperCase().startsWith('SELECT')) {
        return { results: database.prepare(sql).all(...bindings) };
      }
      return { meta: { changes: Number(database.prepare(sql).run(...bindings).changes) } };
    });

    return statement as unknown as D1PreparedStatement;
  }

  const db = {
    prepare,
    batch: async (statements: D1PreparedStatement[]) => {
      batchCallCount += 1;
      const results: unknown[] = [];
      // D1 batches are transactional. Execute synchronously in this adapter so
      // a concurrent fake request cannot see a partially applied batch.
      database.exec('SAVEPOINT d1_batch');
      try {
        for (const statement of statements) {
          const execute = batchExecutors.get(statement);
          if (!execute) throw new Error('Statement was not prepared by this test database');
          results.push(execute());
        }
        database.exec('RELEASE d1_batch');
        return results as D1Result[];
      } catch (error) {
        database.exec('ROLLBACK TO d1_batch; RELEASE d1_batch');
        throw error;
      }
    },
  } as unknown as D1Database;

  return { db, batchCalls: () => batchCallCount };
}
