// Return only directory fields. Do not materialize vault keys, password verifiers,
// recovery codes or factor secrets in the Worker to render the admin user list.
export async function listAdminUserSummaries(db: D1Database) {
  const rows = await db.prepare(`
    SELECT u.id, u.email, u.name, u.role, u.status,
           u.created_at AS creationDate, u.updated_at AS revisionDate,
           (coalesce(u.totp_secret, '') != '' OR coalesce(u.yubikey_key1, '') != ''
            OR coalesce(u.yubikey_key2, '') != '' OR coalesce(u.yubikey_key3, '') != ''
            OR coalesce(u.yubikey_key4, '') != '' OR coalesce(u.yubikey_key5, '') != ''
            OR EXISTS (SELECT 1 FROM webauthn_credentials w
                       WHERE w.user_id = u.id AND w.purpose = 'twoFactor')) AS twoFactorEnabled
    FROM users u ORDER BY u.created_at ASC
  `).all<{
    id: string; email: string; name: string | null; role: string; status: string;
    creationDate: string; revisionDate: string; twoFactorEnabled: number;
  }>();
  return rows.results.map(row => ({
    ...row, role: row.role === 'admin' ? 'admin' : 'user',
    status: row.status === 'banned' ? 'banned' : 'active',
    twoFactorEnabled: Boolean(row.twoFactorEnabled), object: 'user',
  }));
}
