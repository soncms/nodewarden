import { ADVANCE_UPDATED_AT_SQL } from './storage-revision-repo';
import type { Folder } from '../types';

function mapFolderRow(row: any): Folder {
  return {
    id: row.id,
    userId: row.user_id,
    name: row.name,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function getFolder(db: D1Database, id: string): Promise<Folder | null> {
  const row = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE id = ?')
    .bind(id)
    .first<any>();
  if (!row) return null;
  return mapFolderRow(row);
}

export async function getFolderForUser(db: D1Database, id: string, userId: string): Promise<Folder | null> {
  const row = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE id = ? AND user_id = ?')
    .bind(id, userId)
    .first<any>();
  if (!row) return null;
  return mapFolderRow(row);
}

export async function saveFolder(db: D1Database, folder: Folder): Promise<void> {
  await db
    .prepare(
      'INSERT INTO folders(id, user_id, name, created_at, updated_at) VALUES(?, ?, ?, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at WHERE user_id=excluded.user_id'
    )
    .bind(folder.id, folder.userId, folder.name, folder.createdAt, folder.updatedAt)
    .run();
}

export async function updateOwnedFolder(db: D1Database, folder: Folder, previousRevision: string): Promise<boolean> {
  const updated = await db.prepare('UPDATE folders SET name = ?, updated_at = ? WHERE user_id = ? AND id = ? AND updated_at = ?')
    .bind(folder.name, folder.updatedAt, folder.userId, folder.id, previousRevision).run();
  return updated.meta.changes === 1;
}

export async function deleteFolder(db: D1Database, id: string, userId: string): Promise<void> {
  await db.prepare('DELETE FROM folders WHERE id = ? AND user_id = ?').bind(id, userId).run();
}

export async function clearFolderFromCiphers(
  db: D1Database,
  userId: string,
  folderId: string
): Promise<void> {
  const now = new Date().toISOString();
  await db
    .prepare(
      `UPDATE ciphers
       SET folder_id = NULL, updated_at = ${ADVANCE_UPDATED_AT_SQL},
           data = json_remove(data, '$.folderId', '$.folder_id', '$.updatedAt', '$.revisionDate')
       WHERE user_id = ?
         AND (
           folder_id = ?
           OR json_extract(data, '$.folderId') = ?
           OR json_extract(data, '$.folder_id') = ?
         )`
    )
    .bind(now, userId, folderId, folderId, folderId)
    .run();
}

export async function bulkDeleteFolders(
  db: D1Database,
  userId: string,
  ids: string[],
  updateRevisionDate: (userId: string) => Promise<string>
): Promise<string | null> {
  const uniqueIds = Array.from(new Set(ids.map((id) => String(id || '').trim()).filter(Boolean)));
  if (!uniqueIds.length) return null;

  const now = new Date().toISOString();
  // Use one materialized ID list per bounded chunk instead of expanding
  // each ID into three placeholders and rescanning all legacy cipher JSON
  // after every 32 folders. Both statements stay inside one D1 transaction.
  const chunkSize = 500;
  const statements: D1PreparedStatement[] = [];
  for (let i = 0; i < uniqueIds.length; i += chunkSize) {
    const idsJson = JSON.stringify(uniqueIds.slice(i, i + chunkSize));
    statements.push(
      db.prepare(
        `WITH wanted(id) AS MATERIALIZED (SELECT value FROM json_each(?))
         UPDATE ciphers SET folder_id = NULL, updated_at = ${ADVANCE_UPDATED_AT_SQL},
             data = json_remove(data, '$.folderId', '$.folder_id', '$.updatedAt', '$.revisionDate')
         WHERE user_id = ? AND (folder_id IN (SELECT id FROM wanted)
           OR json_extract(data, '$.folderId') IN (SELECT id FROM wanted)
           OR json_extract(data, '$.folder_id') IN (SELECT id FROM wanted))`
      ).bind(idsJson, now, userId),
      db.prepare('DELETE FROM folders WHERE user_id = ? AND id IN (SELECT value FROM json_each(?))')
        .bind(userId, idsJson)
    );
  }

  await db.batch(statements);

  return updateRevisionDate(userId);
}

export async function getAllFolders(db: D1Database, userId: string): Promise<Folder[]> {
  const res = await db
    .prepare('SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC')
    .bind(userId)
    .all<any>();
  return (res.results || []).map((row) => mapFolderRow(row));
}

export async function getFoldersPage(db: D1Database, userId: string, limit: number, offset: number): Promise<Folder[]> {
  const res = await db
    .prepare(
      'SELECT id, user_id, name, created_at, updated_at FROM folders WHERE user_id = ? ORDER BY updated_at DESC LIMIT ? OFFSET ?'
    )
    .bind(userId, limit, offset)
    .all<any>();
  return (res.results || []).map((row) => mapFolderRow(row));
}
