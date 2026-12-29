// Shared by local imports (Worker) and remote imports (Durable Object).
// Do not expire a slow writer's gate: the same fixed shadow tables are used by
// both paths. An abruptly terminated Worker needs operator recovery; see
// BACKUP_RESTORE_SAFETY.md before clearing a stranded gate.
export const RESTORE_GATE_CONFIG_KEY = 'backup.restore.active.v1';
export const LEGACY_RUNNER_LOCK_KEY = 'backup.runner.lock.v1';

export class RestoreGateBusy extends Error {}

export async function withExclusiveRestore<T>(db: D1Database, restore: () => Promise<T>, operation = 'restore'): Promise<T> {
  const owner = JSON.stringify({ operation, startedAt: new Date().toISOString(), id: crypto.randomUUID() });
  try {
    await db.prepare('INSERT INTO config(key, value) VALUES(?, ?)').bind(RESTORE_GATE_CONFIG_KEY, owner).run();
  } catch (error) {
    if (error instanceof Error && /unique constraint failed:\s*config\.key\b/i.test(error.message)) {
      throw new RestoreGateBusy('Another restore or account cleanup owns the backup restore gate. See BACKUP_RESTORE_SAFETY.md if interrupted.');
    }
    throw error;
  }
  try {
    return await restore();
  } finally {
    // Do not mask the actual outcome, especially a successful DB commit.
    try {
      await db.prepare('DELETE FROM config WHERE key = ? AND value = ?').bind(RESTORE_GATE_CONFIG_KEY, owner).run();
    } catch {
      console.error('Backup restore gate could not be released. See BACKUP_RESTORE_SAFETY.md');
    }
  }
}
