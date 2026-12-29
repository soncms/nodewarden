import type { Env, User } from '../types';
import { deleteBlobObject, getAttachmentObjectKey, getBlobStorageKind, getSendFileObjectKey } from './blob-store';
import { RESTORE_GATE_CONFIG_KEY, withExclusiveRestore, RestoreGateBusy } from './backup-restore-gate';

const batchSize = 32;
const insertJob = 'INSERT INTO pending_blob_deletes(backend, kind, parent_id, file_id)';

// Every statement sees the same target and gate until the final cascading delete.
export async function deleteAccountAndQueueFiles(env: Env, target: User, actor: User) {
  const db = env.DB;
  const backend = getBlobStorageKind(env);
  const guard = `EXISTS (SELECT 1 FROM users WHERE id = ? AND security_stamp = ?)
    AND EXISTS (SELECT 1 FROM users WHERE id = ? AND security_stamp = ? AND role = 'admin' AND status = 'active')
    AND NOT EXISTS (SELECT 1 FROM config WHERE key = ?)`;
  const args = [target.id, target.securityStamp, actor.id, actor.securityStamp, RESTORE_GATE_CONFIG_KEY];
  const [attachments, sends, deleted] = await db.batch([
    db.prepare(`${insertJob} SELECT ?, 'attachment', a.cipher_id, a.id FROM attachments a
      JOIN ciphers c ON c.id = a.cipher_id WHERE c.user_id = ? AND ${guard}`)
      .bind(backend, target.id, ...args),
    db.prepare(`${insertJob} SELECT ?, 'send', id,
      CASE WHEN json_type(data, '$.id') = 'text' THEN json_extract(data, '$.id') END
      FROM sends WHERE user_id = ? AND type = 1 AND ${guard}`).bind(backend, target.id, ...args),
    db.prepare(`DELETE FROM users WHERE id = ? AND ${guard}`).bind(target.id, ...args),
  ]);
  return { deleted: deleted.meta.changes > 0, queued: attachments.meta.changes + sends.meta.changes };
}

// An upload may already be streaming when the account and its reservation disappear.
export async function queueOrphanedUpload(env: Env, kind: 'attachment' | 'send', parentId: string, fileId: string) {
  const live = kind === 'attachment' ? 'SELECT 1 FROM attachments WHERE cipher_id = ? AND id = ?'
    : "SELECT 1 FROM sends WHERE id = ? AND type = 1 AND json_extract(data, '$.id') = ?";
  const result = await env.DB.prepare(`${insertJob} SELECT ?, ?, ?, ? WHERE NOT EXISTS (${live})`)
    .bind(getBlobStorageKind(env), kind, parentId, fileId, parentId, fileId).run();
  return result.meta.changes > 0;
}

interface PendingDelete {
  id: number;
  kind: 'attachment' | 'send';
  parent_id: string;
  file_id: string;
  live: number;
}

export async function drainAccountBlobDeletes(env: Env): Promise<boolean> {
  const db = env.DB;
  const backend = getBlobStorageKind(env);
  if (!backend) return false;
  const pending = () => db.prepare('SELECT 1 FROM pending_blob_deletes WHERE backend = ? LIMIT 1').bind(backend).first();
  if (!await pending()) return true;
  try {
    return await withExclusiveRestore(db, async () => {
      // Re-read references under the restore gate. A restored object can reuse a
      // deleted account's logical key, even when its ciphertext is different.
      const { results } = await db.prepare(`SELECT id, kind, parent_id, file_id,
        CASE kind WHEN 'attachment' THEN EXISTS (
          SELECT 1 FROM attachments a WHERE a.id = p.file_id AND a.cipher_id = p.parent_id)
        ELSE EXISTS (SELECT 1 FROM sends s WHERE s.id = p.parent_id) END AS live
        FROM pending_blob_deletes p WHERE backend = ? ORDER BY attempts, id LIMIT ?`)
        .bind(backend, batchSize).all<PendingDelete>();
      const done: number[] = [];
      const failed: number[] = [];
      for (let i = 0; i < results.length; i += 4) {
        await Promise.all(results.slice(i, i + 4).map(async row => {
          try {
            if (!row.live) {
              const key = row.kind === 'attachment' ? getAttachmentObjectKey(row.parent_id, row.file_id)
                : getSendFileObjectKey(row.parent_id, row.file_id);
              await deleteBlobObject(env, key);
            }
            done.push(row.id);
          } catch {
            failed.push(row.id);
          }
        }));
      }
      // A lost acknowledgement leaves an idempotent delete for the next cron tick.
      const updates: D1PreparedStatement[] = [];
      if (done.length) updates.push(db.prepare(`DELETE FROM pending_blob_deletes WHERE id IN (${done.map(() => '?')})`).bind(...done));
      if (failed.length) {
        console.warn(`Account cleanup deferred ${failed.length} file deletes`);
        updates.push(db.prepare(`UPDATE pending_blob_deletes SET attempts = attempts + 1 WHERE id IN (${failed.map(() => '?')})`).bind(...failed));
      }
      if (updates.length) await db.batch(updates);
      return !await pending();
    }, 'account-cleanup');
  } catch (error) {
    if (error instanceof RestoreGateBusy) return false;
    throw error;
  }
}
