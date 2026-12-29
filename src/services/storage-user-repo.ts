import type { AccountPasskeyCredential, JWTPayload, User } from '../types';
import { ensureAccountPasskeySchema, prepareTwoFactorPasskeyInsert } from './storage-account-passkey-repo';

type SafeBind = (stmt: D1PreparedStatement, ...values: any[]) => D1PreparedStatement;
const USER_SELECT_COLUMNS =
  'id, email, name, master_password_hint, master_password_hash, key, private_key, public_key, ' +
  'kdf_type, kdf_iterations, kdf_memory, kdf_parallelism, security_stamp, role, status, verify_devices, ' +
  'totp_secret, totp_recovery_code, yubikey_key1, yubikey_key2, yubikey_key3, yubikey_key4, yubikey_key5, yubikey_nfc, api_key, user_key_id, created_at, updated_at';

function mapUserRow(row: any): User {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    masterPasswordHint: row.master_password_hint ?? null,
    masterPasswordHash: row.master_password_hash,
    key: row.key,
    privateKey: row.private_key,
    publicKey: row.public_key,
    kdfType: row.kdf_type,
    kdfIterations: row.kdf_iterations,
    kdfMemory: row.kdf_memory ?? undefined,
    kdfParallelism: row.kdf_parallelism ?? undefined,
    securityStamp: row.security_stamp,
    role: row.role === 'admin' ? 'admin' : 'user',
    status: row.status === 'banned' ? 'banned' : 'active',
    verifyDevices: row.verify_devices == null ? false : !!row.verify_devices,
    totpSecret: row.totp_secret ?? null,
    totpRecoveryCode: row.totp_recovery_code ?? null,
    yubikeyKey1: row.yubikey_key1 ?? null,
    yubikeyKey2: row.yubikey_key2 ?? null,
    yubikeyKey3: row.yubikey_key3 ?? null,
    yubikeyKey4: row.yubikey_key4 ?? null,
    yubikeyKey5: row.yubikey_key5 ?? null,
    yubikeyNfc: !!row.yubikey_nfc,
    apiKey: row.api_key ?? null,
    userKeyId: row.user_key_id ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function getUser(db: D1Database, email: string): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE email = ?`)
    .bind(email.toLowerCase())
    .first<any>();
  if (!row) return null;
  return mapUserRow(row);
}

export async function getUserById(db: D1Database, id: string): Promise<User | null> {
  const row = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users WHERE id = ?`)
    .bind(id)
    .first<any>();
  if (!row) return null;
  return mapUserRow(row);
}

/** Check the current user and (when bound) device in one D1 statement. */
export async function getAuthorizedUser(
  db: D1Database, claims: Pick<JWTPayload, 'sub' | 'sstamp' | 'did' | 'dstamp'>
): Promise<User | null> {
  const { sub, sstamp, did, dstamp } = claims;
  if (typeof sub !== 'string' || !sub || typeof sstamp !== 'string' || !sstamp) return null;
  const select = `SELECT ${USER_SELECT_COLUMNS} FROM users WHERE id = ? AND security_stamp = ? AND status = 'active'`;
  let stmt: D1PreparedStatement;
  if (did === undefined && dstamp === undefined) {
    // Device-less API clients still require an active user and matching stamp.
    stmt = db.prepare(select).bind(sub, sstamp);
  } else {
    if (typeof did !== 'string' || !did || typeof dstamp !== 'string' || !dstamp) return null;
    stmt = db.prepare(select +
      ' AND EXISTS (SELECT 1 FROM devices WHERE user_id = users.id AND device_identifier = ? AND session_stamp = ?)'
    ).bind(sub, sstamp, did, dstamp);
  }
  const row = await stmt.first();
  return row ? mapUserRow(row) : null;
}

export async function getUserCount(db: D1Database): Promise<number> {
  const row = await db.prepare('SELECT COUNT(*) AS count FROM users').first<{ count: number }>();
  return Number(row?.count || 0);
}

export async function getAllUsers(db: D1Database): Promise<User[]> {
  const res = await db
    .prepare(`SELECT ${USER_SELECT_COLUMNS} FROM users ORDER BY created_at ASC`)
    .all<any>();
  return (res.results || []).map((row) => mapUserRow(row));
}

function prepareRegistration(db: D1Database, safeBind: SafeBind, user: User, invite?: {code: string; now: string}): D1PreparedStatement {
  const email = user.email.toLowerCase();
  const stmt = db.prepare(
    'INSERT INTO users(id, email, name, master_password_hint, master_password_hash, key, private_key, public_key, kdf_type, kdf_iterations, kdf_memory, kdf_parallelism, security_stamp, role, status, verify_devices, totp_secret, totp_recovery_code, yubikey_key1, yubikey_key2, yubikey_key3, yubikey_key4, yubikey_key5, yubikey_nfc, api_key, created_at, updated_at) ' +
    'SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? ' +
    (invite
      ? "WHERE EXISTS (SELECT 1 FROM invites WHERE code = ? AND status = 'active' AND expires_at > ?)"
      : 'WHERE NOT EXISTS (SELECT 1 FROM users LIMIT 1)')
  );
  return safeBind(
    stmt,
    user.id,
    email,
    user.name,
    user.masterPasswordHint,
    user.masterPasswordHash,
    user.key,
    user.privateKey,
    user.publicKey,
    user.kdfType,
    user.kdfIterations,
    user.kdfMemory,
    user.kdfParallelism,
    user.securityStamp,
    user.role,
    user.status,
    user.verifyDevices ? 1 : 0,
    user.totpSecret,
    user.totpRecoveryCode,
    user.yubikeyKey1,
    user.yubikeyKey2,
    user.yubikeyKey3,
    user.yubikeyKey4,
    user.yubikeyKey5,
    user.yubikeyNfc ? 1 : 0,
    user.apiKey,
    user.createdAt,
    user.updatedAt,
    ...(invite ? [invite.code, invite.now] : [])
  );
}

// Only update the fields explicitly changed by this request. Never resurrect a
// deleted user or roll back unrelated account data from a stale row snapshot.
const ACCOUNT_COLUMNS = {
  masterPasswordHint: 'master_password_hint', masterPasswordHash: 'master_password_hash',
  key: 'key', privateKey: 'private_key', publicKey: 'public_key', securityStamp: 'security_stamp',
  status: 'status', totpSecret: 'totp_secret', totpRecoveryCode: 'totp_recovery_code',
  yubikeyKey1: 'yubikey_key1', yubikeyKey2: 'yubikey_key2', yubikeyKey3: 'yubikey_key3',
  yubikeyKey4: 'yubikey_key4', yubikeyKey5: 'yubikey_key5', yubikeyNfc: 'yubikey_nfc', apiKey: 'api_key',
} as const satisfies Partial<Record<keyof User, string>>;
type AccountColumn = keyof typeof ACCOUNT_COLUMNS;
const accountFields = Object.keys(ACCOUNT_COLUMNS) as AccountColumn[];
function sqlValue(value: User[AccountColumn]) {
  return typeof value === 'boolean' ? Number(value) : value ?? null;
}
const yubiKeyFields: AccountColumn[] = ['yubikeyKey1', 'yubikeyKey2', 'yubikeyKey3', 'yubikeyKey4', 'yubikeyKey5', 'yubikeyNfc'];

function accountMutation(before: User, after: User, required: AccountColumn[] = []) {
  if (before.id !== after.id) {
    throw new Error('Invalid account update');
  }
  const changed = accountFields.filter(k => sqlValue(before[k]) !== sqlValue(after[k]));
  const guarded = new Set<AccountColumn>(['securityStamp', 'masterPasswordHash', 'status', ...changed, ...required]);
  if (yubiKeyFields.some(k => guarded.has(k))) yubiKeyFields.forEach(k => guarded.add(k));
  const assignments = [...changed.map(k => ACCOUNT_COLUMNS[k] + ' = ?'), 'updated_at = MAX(updated_at, ?)'];
  const predicate = 'id = ? AND ' + [...guarded].map(k => ACCOUNT_COLUMNS[k] + ' IS ?').join(' AND ');
  const values = [before.id, ...[...guarded].map(k => sqlValue(before[k]))];
  return {
    predicate, values,
    prepare(db: D1Database) {
      return db.prepare('UPDATE users SET ' + assignments.join(', ') + ' WHERE ' + predicate)
        .bind(...changed.map(k => sqlValue(after[k])), after.updatedAt, ...values);
    },
  };
}

export type TwoFactorChange = 'yubikey' | 'authenticator' | 'disableWebAuthn' | AccountPasskeyCredential;

export async function updateTwoFactor(db: D1Database, safeBind: SafeBind, before: User, after: User,
  change: TwoFactorChange): Promise<boolean> {
  const required: AccountColumn[] = ['totpRecoveryCode'];
  if (change === 'yubikey') required.push(...yubiKeyFields);
  if (change === 'authenticator') required.push('totpSecret');
  const account = accountMutation(before, after, required);
  const guard = 'EXISTS (SELECT 1 FROM users WHERE ' + account.predicate + ')';
  const statements: D1PreparedStatement[] = [];
  if (change === 'disableWebAuthn' || typeof change === 'object') {
    await ensureAccountPasskeySchema(db);
    if (change === 'disableWebAuthn') {
      statements.push(db.prepare("DELETE FROM webauthn_credentials WHERE user_id = ? AND purpose = 'twoFactor' AND " + guard)
        .bind(before.id, ...account.values));
    } else {
      if (change.userId !== before.id || change.purpose !== 'twoFactor') throw new Error('Invalid two-factor credential');
      statements.push(prepareTwoFactorPasskeyInsert(db, safeBind, change, guard, account.values));
    }
  }
  // D1 serializes the batch. Keep the observed account intact until every
  // dependent write has checked the same predicate, even with no refresh tokens.
  statements.push(db.prepare('DELETE FROM refresh_tokens WHERE user_id = ? AND ' + guard)
    .bind(before.id, ...account.values), account.prepare(db));
  const results = await db.batch(statements);
  return results[results.length - 1].meta.changes === 1;
}

type SessionTable = 'refresh_tokens' | 'trusted_two_factor_device_tokens' | 'devices';
function revokeForStamp(db: D1Database, table: SessionTable, before: User, after: User) {
  if (before.securityStamp === after.securityStamp) throw new Error('Session revocation requires a new security stamp');
  return db.prepare('DELETE FROM ' + table +
    ' WHERE user_id = ? AND EXISTS (SELECT 1 FROM users WHERE id = ? AND security_stamp = ?)'
  ).bind(before.id, before.id, after.securityStamp);
}

export async function clearDeviceSessions(db: D1Database, before: User, after: User) {
  const [write, trusted, sessions, devices] = await db.batch([
    accountMutation(before, after).prepare(db),
    revokeForStamp(db, 'trusted_two_factor_device_tokens', before, after),
    revokeForStamp(db, 'refresh_tokens', before, after),
    revokeForStamp(db, 'devices', before, after),
  ]);
  return write.meta.changes === 1
    ? { removedTrusted: trusted.meta.changes, removedSessions: sessions.meta.changes, removedDevices: devices.meta.changes }
    : null;
}

export async function updateAccount(db: D1Database, before: User, after: User,
  revokeWithNewStamp = false): Promise<boolean> {
  const write = accountMutation(before, after).prepare(db);
  if (!revokeWithNewStamp) return (await write.run()).meta.changes === 1;
  // The freshly generated stamp makes the revocation conditional on the first
  // statement winning. D1 commits both operations or neither.
  const [result] = await db.batch([write, revokeForStamp(db, 'refresh_tokens', before, after)]);
  return result.meta.changes === 1;
}

export async function upgradePasswordVerifier(
  db: D1Database,
  userId: string,
  expectedVerifier: string,
  securityStamp: string,
  newVerifier: string
): Promise<boolean> {
  // Update only the verifier, preserving vault keys, timestamps and sessions.
  // A concurrent password change, disable or delete must not be overwritten.
  const result = await db.prepare(
    "UPDATE users SET master_password_hash = ? WHERE id = ? AND master_password_hash = ? AND security_stamp = ? AND status = 'active'"
  ).bind(newVerifier, userId, expectedVerifier, securityStamp).run();
  return (result.meta.changes ?? 0) > 0;
}

export async function setUserKeyId(db: D1Database, userId: string, userKeyId: string): Promise<boolean> {
  // Write-once like the Bitwarden server. Account edits never touch this column.
  const result = await db.prepare(
    'UPDATE users SET user_key_id = ? WHERE id = ? AND user_key_id IS NULL'
  ).bind(userKeyId, userId).run();
  return (result.meta.changes ?? 0) > 0;
}

export async function createFirstUser(db: D1Database, safeBind: SafeBind, user: User): Promise<boolean> {
  const result = await prepareRegistration(db, safeBind, user).run();
  return result.meta.changes === 1;
}

export async function createInvitedUser(db: D1Database, safeBind: SafeBind, user: User, code: string): Promise<boolean> {
  const now = new Date().toISOString();
  // The same eligibility predicate and cutoff apply to both statements. D1
  // serializes the batch, so no other registration can claim this invitation.
  const [insert] = await db.batch([
    prepareRegistration(db, safeBind, user, { code, now }),
    db.prepare("UPDATE invites SET used_by = ?, status = 'used', updated_at = ? " +
      "WHERE code = ? AND status = 'active' AND expires_at > ? AND EXISTS (SELECT 1 FROM users WHERE id = ?)").bind(
      user.id, now, code, now, user.id
    ),
  ]);
  return insert.meta.changes === 1;
}

export async function deleteUserById(db: D1Database, id: string): Promise<boolean> {
  const result = await db.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
  return (result.meta.changes ?? 0) > 0;
}
