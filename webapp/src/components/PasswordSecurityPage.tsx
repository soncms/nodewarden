import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { AlertTriangle, CheckCircle2, Copy, ExternalLink, Eye, EyeOff, Pencil, RefreshCw, ScanSearch, ShieldAlert, ShieldCheck, Trash2, Unplug } from 'lucide-preact';
import { Link } from 'wouter';
import { copyToClipboard, draftFromCipher, maskSecret } from '@/components/vault/vault-page-helpers';
import { getPasswordSecurityState, setSecurityFilter, subscribePasswordSecurityState, syncPasswordSecurity } from '@/lib/password-security-cache';
import { isEligibleCipher } from '@/lib/password-security';
import { defaultGeneratorSettings, generatePassword } from '@/lib/password-generator';
import { t } from '@/lib/i18n';
import type { Cipher, VaultDraft } from '@/lib/types';

interface PasswordSecurityPageProps {
  account: string;
  email: string;
  vaultKey?: string;
  onDelete: (cipher: Cipher) => Promise<void>;
  ciphers: Cipher[];
  loading: boolean;
  onUpdate: (cipher: Cipher, draft: VaultDraft) => Promise<void>;
  onVerify: (email: string, password: string) => Promise<void>;
}

function website(cipher: Cipher) {
  for (const entry of cipher.login?.uris || []) {
    const uri = entry.decUri?.trim();
    if (!uri) continue;
    try {
      const url = new URL(uri.includes('://') ? uri : 'https://' + uri);
      if (['https:', 'http:'].includes(url.protocol) && !url.username && !url.password) return url;
    } catch { /* Ignore invalid or non-web URIs. */ }
  }
}

function formatCheckedAt(value: number): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(value);
}

export default function PasswordSecurityPage(props: PasswordSecurityPageProps) {
  const [securityState, setSecurityState] = useState(() => getPasswordSecurityState(props.account));
  const [action, setAction] = useState<{ cipher: Cipher; kind: 'edit' | 'delete' } | null>(null);
  const [revealedPasswordIds, setRevealedPasswordIds] = useState<Set<string>>(() => new Set());
  useEffect(() => {
    const refresh = () => setSecurityState(getPasswordSecurityState(props.account));
    const unsubscribe = subscribePasswordSecurityState(refresh);
    refresh();
    return unsubscribe;
  }, [props.account]);
  useEffect(() => {
    setRevealedPasswordIds(new Set());
    if (!props.loading && !action) syncPasswordSecurity(props.account, props.ciphers, false, props.vaultKey);
  }, [props.account, props.ciphers, props.loading, action, props.vaultKey]);

  const { report, scannedAt, scanning, total, scanError, filter } = securityState;
  const eligibleCount = useMemo(() => props.ciphers.filter(isEligibleCipher).length, [props.ciphers]);
  const ciphersById = useMemo(() => new Map(props.ciphers.map((cipher) => [cipher.id, cipher])), [props.ciphers]);
  const filteredItems = useMemo(() => {
    if (!report || filter === 'all') return report?.items || [];
    if (filter === 'exposed') return report.items.filter((item) => (item.exposedCount || 0) > 0);
    if (filter === 'reused') return report.items.filter((item) => item.reusedCount > 1);
    return report.items.filter((item) => item.weak);
  }, [filter, report]);
  const revealable = useMemo(() => (report?.items || []).filter(item => {
    const cipher = ciphersById.get(item.cipherId);
    return cipher && !cipher.reprompt && isEligibleCipher(cipher);
  }), [report, ciphersById]);
  const allPasswordsVisible = revealable.length > 0 && revealable.every(item => revealedPasswordIds.has(item.cipherId));

  const togglePasswordVisibility = (cipherId: string) => {
    setRevealedPasswordIds((current) => {
      const next = new Set(current);
      if (next.has(cipherId)) next.delete(cipherId);
      else next.add(cipherId);
      return next;
    });
  };

  const toggleAllPasswordVisibility = () => {
    if (!report) return;
    setRevealedPasswordIds(allPasswordsVisible ? new Set() : new Set(revealable.map((item) => item.cipherId)));
  };

  const pendingDeletes = useRef(new Set<string>());
  async function trash(cipher: Cipher) {
    if (!isEligibleCipher(cipher) || pendingDeletes.current.has(cipher.id)) return;
    pendingDeletes.current.add(cipher.id);
    try {
      await props.onDelete(cipher);
    } finally {
      pendingDeletes.current.delete(cipher.id);
    }
  }

  const scan = () => {
    setRevealedPasswordIds(new Set());
    syncPasswordSecurity(props.account, props.ciphers, true, props.vaultKey);
  };

  return (
    <section className="password-security-page" aria-label={t('txt_password_security')}>
      <div className="password-security-intro card">
        <div className="password-security-intro-icon"><ShieldCheck size={22} /></div>
        <div>
          <h2>{t('txt_password_security')}</h2>
          <p>{t('txt_password_security_privacy')}</p>
          <p className="password-security-checked-at">{t('txt_password_security_manual')}</p>
          {scannedAt && <p className="password-security-checked-at">{t('txt_password_security_last_checked', { value: formatCheckedAt(scannedAt) })}</p>}
        </div>
        <div className="password-security-intro-actions">
          {revealable.length > 0 && <button type="button" className="btn btn-secondary password-security-toggle-all" onClick={toggleAllPasswordVisibility}>
            {allPasswordsVisible ? <EyeOff size={16} className="btn-icon" /> : <Eye size={16} className="btn-icon" />}
            {allPasswordsVisible ? t('txt_password_security_hide_all') : t('txt_password_security_show_all')}
          </button>}
          <button type="button" className="btn btn-primary password-security-scan" disabled={props.loading || scanning || eligibleCount === 0} onClick={scan}>
            {scanning ? <RefreshCw size={16} className="btn-icon spin" /> : <ScanSearch size={16} className="btn-icon" />}
            {scanning ? t('txt_checking_password_security') : report ? t('txt_recheck_password_security') : t('txt_check_password_security')}
          </button>
        </div>
      </div>

      {!report && !scanning && !props.loading && (
        <div className="password-security-empty card">
          <ShieldCheck size={26} aria-hidden="true" />
          <strong>{eligibleCount ? t('txt_password_security_ready') : t('txt_password_security_no_login')}</strong>
          {!eligibleCount && <span>{t('txt_password_security_no_login_help')}</span>}
        </div>
      )}

      {(scanning || report) && (
        <div className="password-security-summary" aria-live="polite">
          <SecurityMetric icon={<ShieldAlert size={18} />} tone="danger" label={t('txt_exposed_passwords')} value={report?.exposedCount ?? 0} active={filter === 'exposed'} disabled={!report} onClick={() => setSecurityFilter('exposed')} />
          <SecurityMetric icon={<AlertTriangle size={18} />} tone="warning" label={t('txt_reused_passwords')} value={report?.reusedCount ?? 0} active={filter === 'reused'} disabled={!report} onClick={() => setSecurityFilter('reused')} />
          <SecurityMetric icon={<AlertTriangle size={18} />} tone="warning" label={t('txt_weak_passwords')} value={report?.weakCount ?? 0} active={filter === 'weak'} disabled={!report} onClick={() => setSecurityFilter('weak')} />
          <SecurityMetric icon={<CheckCircle2 size={18} />} tone="primary" label={t('txt_passwords_checked')} value={`${report?.checkedCount || 0} / ${scanning ? total : report?.eligibleCount || 0}`} active={filter === 'all'} disabled={!report} onClick={() => setSecurityFilter('all')} />
        </div>
      )}

      {scanError && <div className="password-security-notice warning card" role="alert"><Unplug size={16} />{t('txt_password_security_check_failed')}</div>}

      {report && (
        <section className="password-security-results card">
          {report.unavailableCount > 0 && (
            <div className="password-security-notice warning"><Unplug size={16} />{t('txt_password_security_unavailable', { count: report.unavailableCount })}</div>
          )}
          {scanning && !filteredItems.length ? (
            <div className="password-security-empty compact" role="status"><RefreshCw className="spin" size={20} />{t('txt_checking_password_security')}</div>
          ) : !report.items.length ? (
            <div className="password-security-empty compact"><CheckCircle2 size={25} /><strong>{t('txt_no_password_risks')}</strong></div>
          ) : !filteredItems.length ? (
            <div className="password-security-empty compact"><CheckCircle2 size={25} /><strong>{t('txt_no_password_risks_in_filter')}</strong></div>
          ) : (
            <div className="password-security-list">
              {filteredItems.map((item) => {
                const cipher = ciphersById.get(item.cipherId);
                if (!cipher || !isEligibleCipher(cipher)) return null;
                const name = cipher.decName || t('txt_no_name');
                const site = !cipher.reprompt && website(cipher);
                const password = String(cipher?.login?.decPassword || '');
                const passwordVisible = !cipher.reprompt && revealedPasswordIds.has(item.cipherId);
                return <article className="password-security-item" key={item.cipherId}>
                  <div className="password-security-item-main">
                    <div className="password-security-item-header">
                      <strong>{name}</strong>
                      <div className="password-security-badges">
                        {item.pending && <span className="risk-badge muted">{t('txt_checking_password_security')}</span>}
                        {!item.pending && item.exposedCount === null && <span className="risk-badge muted">{t('txt_password_security_not_checked')}</span>}
                        {(item.exposedCount || 0) > 0 && <span className="risk-badge danger">{t('txt_password_security_exposed_short', { count: item.exposedCount || 0 })}</span>}
                        {item.weak && <span className="risk-badge weak">{t('txt_password_security_weak_short')}</span>}
                        {item.reusedCount > 1 && <span className="risk-badge reused">{t('txt_password_security_reused_short')}</span>}
                      </div>
                    </div>
                    {!cipher.reprompt && cipher.login?.decUsername && <span className="password-security-username">{cipher.login.decUsername}</span>}
                    <span className="password-security-password">{passwordVisible ? password : maskSecret(password)}</span>
                  </div>
                  <div className="password-security-item-actions">
                    {!cipher.reprompt && <button type="button" className="btn btn-secondary small" onClick={() => togglePasswordVisibility(item.cipherId)}>
                      {passwordVisible ? <EyeOff size={14} className="btn-icon" /> : <Eye size={14} className="btn-icon" />}
                      {passwordVisible ? t('txt_hide') : t('txt_reveal')}
                    </button>}
                    {site && <a href={site.href} className="btn btn-secondary small" target="_blank" rel="noopener noreferrer" title={site.hostname}>
                      <ExternalLink size={14} className="btn-icon" />{t('txt_website')}
                    </a>}
                    <Link href={`/vault?cipher=${encodeURIComponent(item.cipherId)}`} className="btn btn-secondary small">
                      <ExternalLink size={14} className="btn-icon" />{t('txt_password_security_jump')}
                    </Link>
                    <button type="button" className="btn btn-secondary small" disabled={props.loading || cipher.unresolved} onClick={() => setAction({ cipher, kind: 'edit' })}>
                      <Pencil size={14} className="btn-icon" />{t('txt_change_password')}
                    </button>
                    <button type="button" className="btn btn-secondary small" disabled={props.loading}
                      onClick={() => {
                        if (cipher.reprompt) setAction({ cipher, kind: 'delete' });
                        else void trash(cipher).catch(() => { /* The vault action reports the failure. */ });
                      }}>
                      <Trash2 size={14} className="btn-icon" />{t('txt_delete')}
                    </button>
                  </div>
                </article>;
              })}
            </div>
          )}
        </section>
      )}
      {action && <PasswordActionDialog cipher={action.cipher} deleting={action.kind === 'delete'}
        current={ciphersById.get(action.cipher.id)} email={props.email} onDelete={trash}
        onVerify={props.onVerify} onUpdate={props.onUpdate} close={() => setAction(null)} />}
    </section>
  );
}

function PasswordActionDialog({ cipher, current, email, onUpdate, onVerify, onDelete, deleting, close }: Pick<PasswordSecurityPageProps, 'email' | 'onUpdate' | 'onVerify' | 'onDelete'> & {
  deleting: boolean;
  cipher: Cipher;
  current?: Cipher;
  close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [locked, setLocked] = useState(!!cipher.reprompt);
  const [value, setValue] = useState('');
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const latest = useRef(current);
  latest.current = current;
  const site = website(cipher);
  const canSubmit = !busy && (locked ? !!value : !!value.trim() && value !== cipher.login?.decPassword);
  useEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);

  async function submit() {
    if (!canSubmit) return;
    if (!current || !isEligibleCipher(current) || current.revisionDate !== cipher.revisionDate || current.reprompt !== cipher.reprompt) {
      setError(t('txt_item_changed_elsewhere'));
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (locked) {
        await onVerify(email, value);
        setValue('');
        if (deleting) {
          const item = latest.current;
          if (!dialog.current?.open || !item || !isEligibleCipher(item) || item.revisionDate !== cipher.revisionDate || item.reprompt !== cipher.reprompt) {
            setError(t('txt_item_changed_elsewhere'));
            return;
          }
          await onDelete(item);
          close();
        } else {
          setLocked(false);
        }
      } else {
        await onUpdate(cipher, { ...draftFromCipher(cipher), loginPassword: value });
        close();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t(locked ? 'txt_unlock_failed' : deleting ? 'txt_delete_item_failed' : 'txt_update_item_failed'));
    } finally {
      setBusy(false);
    }
  }

  return <dialog ref={dialog} className="password-security-editor" aria-labelledby="security-editor-title"
    onCancel={event => { event.preventDefault(); if (!busy) close(); }}>
    <form onSubmit={event => { event.preventDefault(); void submit(); }}>
      <h3 id="security-editor-title">{deleting ? t('txt_delete_item') : locked ? t('txt_unlock_item') : t('txt_change_password')}</h3>
      <strong>{cipher.decName || t('txt_no_name')}</strong>
      {!locked && <>
        {cipher.login?.decUsername && <span>{cipher.login.decUsername}</span>}
        <p>{t('txt_password_security_save_hint')}</p>
        {site && <a href={site.href} target="_blank" rel="noopener noreferrer"><ExternalLink size={14} /> {site.hostname}</a>}
      </>}
      <label className="field">
        <span>{locked ? t('txt_master_password') : t('txt_new_password')}</span>
        <input className="input" key={locked ? 'verify' : 'edit'} type={!locked && visible ? 'text' : 'password'}
          autoComplete={locked ? 'current-password' : 'new-password'} autoFocus required disabled={busy}
          value={value} onInput={event => setValue(event.currentTarget.value)} />
      </label>
      {!locked && <div className="actions">
        <button type="button" className="btn btn-secondary small" disabled={busy}
          onClick={() => setValue(generatePassword({ ...defaultGeneratorSettings.password, length: 20, special: true }))}>
          <RefreshCw size={14} /> {t('txt_password_generator')}
        </button>
        <button type="button" className="btn btn-secondary small" disabled={busy || !value} onClick={() => setVisible(!visible)}>
          {visible ? t('txt_hide') : t('txt_reveal')}
        </button>
        <button type="button" className="btn btn-secondary small" disabled={busy || !value.trim()} onClick={() => copyToClipboard(value)}>
          <Copy size={14} /> {t('txt_copy')}
        </button>
      </div>}
      {error && <div role="alert" className="password-security-notice warning">{error}</div>}
      <div className="actions">
        <button type="button" className="btn btn-secondary" disabled={busy} onClick={close}>{t('txt_cancel')}</button>
        <button type="submit" className="btn btn-secondary" disabled={!canSubmit}>
          {deleting ? t('txt_delete') : locked ? t('txt_unlock') : busy ? t('txt_saving') : t('txt_save')}
        </button>
      </div>
    </form>
  </dialog>;
}

function SecurityMetric(props: { icon: preact.ComponentChildren; tone: 'danger' | 'warning' | 'primary'; label: string; value: string | number; active: boolean; disabled: boolean; onClick: () => void }) {
  return <button type="button" className={`password-security-metric ${props.tone}`} aria-pressed={props.active} disabled={props.disabled} onClick={props.onClick}><span>{props.icon}</span><div><strong>{props.value}</strong><small>{props.label}</small></div></button>;
}
