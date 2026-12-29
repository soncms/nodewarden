import type { User } from '../types';
import { createRecoveryCode } from '../utils/recovery-code';
import { generateUUID } from '../utils/uuid';
import { ensureAccountPasskeySchema } from './storage-account-passkey-repo';

/** Called only after the supplied factor/code has been verified. Consume the
 * exact observed account state once. Scope the following deletes to the new,
 * server-generated stamp so a stale request can't revoke a newer session. */
export async function consumeTwoFactorRecovery(db: D1Database, user: User): Promise<boolean> {
  if (!user.totpRecoveryCode) return false;
  await ensureAccountPasskeySchema(db);
  const now = new Date().toISOString();
  const code = createRecoveryCode();
  const stamp = generateUUID();
  const recovered = ' AND EXISTS (SELECT 1 FROM users WHERE id = ? AND security_stamp = ?)';
  const results = await db.batch([
    db.prepare(
      'UPDATE users SET totp_secret = NULL, yubikey_key1 = NULL, yubikey_key2 = NULL, yubikey_key3 = NULL, ' +
      'yubikey_key4 = NULL, yubikey_key5 = NULL, yubikey_nfc = 0, totp_recovery_code = ?, security_stamp = ?, updated_at = ? ' +
      "WHERE id = ? AND status = 'active' AND master_password_hash = ? AND security_stamp = ? AND totp_recovery_code = ? AND updated_at = ?"
    ).bind(code, stamp, now, user.id, user.masterPasswordHash, user.securityStamp, user.totpRecoveryCode, user.updatedAt),
    db.prepare("DELETE FROM webauthn_credentials WHERE user_id = ? AND purpose = 'twoFactor'" + recovered)
      .bind(user.id, user.id, stamp),
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?' + recovered).bind(user.id, user.id, stamp),
    db.prepare('DELETE FROM trusted_two_factor_device_tokens WHERE user_id = ?' + recovered).bind(user.id, user.id, stamp),
  ]);
  if (results[0].meta.changes !== 1) return false;
  // The login path signs its replacement session using only the committed stamp.
  Object.assign(user, {
    totpSecret: null, yubikeyKey1: null, yubikeyKey2: null, yubikeyKey3: null, yubikeyKey4: null, yubikeyKey5: null,
    yubikeyNfc: false, totpRecoveryCode: code, securityStamp: stamp, updatedAt: now,
  });
  return true;
}
