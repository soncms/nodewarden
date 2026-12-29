// Bind the proposed ISO timestamp at ?. Keep row-version CAS monotonic even
// when another Worker uses an earlier wall clock. No private payload read.
export const ADVANCE_UPDATED_AT_SQL =
  "MAX(?, COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds'), ''))";

type Revision = { revision_date: string };

export async function getRevisionDate(db: D1Database, userId: string): Promise<string> {
  const row = await db.prepare('SELECT revision_date FROM user_revisions WHERE user_id = ?')
    .bind(userId).first<Revision>();
  if (row?.revision_date) return row.revision_date;

  // Concurrent first reads must return the winner's value, not a local guess.
  const stored = await db.prepare(
    'INSERT INTO user_revisions(user_id, revision_date) VALUES(?, ?) ' +
    'ON CONFLICT(user_id) DO UPDATE SET revision_date = COALESCE(NULLIF(user_revisions.revision_date, \'\'), excluded.revision_date) RETURNING revision_date'
  ).bind(userId, new Date().toISOString()).first<Revision>();
  if (!stored) throw new Error('Could not initialize vault revision');
  return stored.revision_date;
}

export async function updateRevisionDate(db: D1Database, userId: string): Promise<string> {
  // Wall clocks in concurrent Workers can be equal or out of order. Sync and
  // offline clients use this persisted timestamp as a version, not just a date.
  const stored = await db.prepare(
    `INSERT INTO user_revisions(user_id, revision_date) VALUES(?, ?)
     ON CONFLICT(user_id) DO UPDATE SET revision_date =
       CASE WHEN strftime('%Y-%m-%dT%H:%M:%fZ', revision_date) >= excluded.revision_date
         THEN COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', revision_date, '+0.001 seconds'), excluded.revision_date)
         ELSE excluded.revision_date END RETURNING revision_date`
  ).bind(userId, new Date().toISOString()).first<Revision>();
  if (!stored) throw new Error('Could not advance vault revision');
  return stored.revision_date;
}
