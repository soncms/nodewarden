// Read only the owner-scoped IDs referenced by this page or operation. A JSON
// parameter avoids one D1 round trip per folder and SQLite's bind-count limit.
export async function getOwnedFolderIds(
  db: D1Database, userId: string, requested: Iterable<string | null | undefined>,
): Promise<Set<string>> {
  const unique = [...new Set(Array.from(requested).filter((id): id is string => !!id))];
  const owned = new Set<string>();
  // Keep each JSON binding modest for large imports and bulk operations.
  const chunkSize = 500;
  for (let i = 0; i < unique.length; i += chunkSize) {
    // Drive the join from requested IDs so a tiny page does not scan all of
    // the user's folders. The primary key resolves each lookup.
    const { results } = await db.prepare(
      'SELECT f.id FROM json_each(?) AS wanted CROSS JOIN folders AS f WHERE f.id = wanted.value AND f.user_id = ?'
    ).bind(JSON.stringify(unique.slice(i, i + chunkSize)), userId).all<{ id: string }>();
    for (const { id } of results) owned.add(id);
  }
  return owned;
}
