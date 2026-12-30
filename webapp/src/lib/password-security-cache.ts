import { base64ToBytes, decryptBw, encryptBw, hkdf } from '@/lib/crypto';
import { checkPasswordHashLeaked, inspectVaultPasswordSecurity, isEligibleCipher, type PasswordSecurityReport } from '@/lib/password-security';
import type { Cipher } from '@/lib/types';

export type PasswordSecurityFilter = 'exposed' | 'reused' | 'weak' | 'all';
export interface PasswordSecurityState {
  report: PasswordSecurityReport | null;
  scannedAt: number | null;
  scanning: boolean;
  total: number;
  scanError: boolean;
  filter: PasswordSecurityFilter;
}

const initial: PasswordSecurityState = {
  report: null, scannedAt: null, scanning: false, total: 0, scanError: false, filter: 'all',
};
const listeners = new Set<() => void>();
let state = initial;
let owner = '';
let scan: ReturnType<typeof createScan> | undefined;
let run: AbortController | undefined;
let lastInput = new WeakSet<Cipher[]>();

function publish(patch: Partial<PasswordSecurityState>) {
  state = { ...state, ...patch };
  listeners.forEach(listener => listener());
}

function storageKey(account: string) {
  return 'nodewarden.password-health.v1.' + account;
}

function readCache(account: string) {
  try { return localStorage.getItem(storageKey(account)); } catch { return null; }
}

export function forgetPasswordSecurity(account: string) {
  clearPasswordSecurityCache();
  try { localStorage.removeItem(storageKey(account)); } catch { /* Storage may be disabled. */ }
}

// Use the browser's calendar day, including local daylight saving transitions.
function dayOf(time: number) {
  return new Date(time).toDateString();
}

function createScan(account: string, vaultKey: string | undefined, manual: boolean) {
  const controller = new AbortController();
  const day = dayOf(Date.now());
  const counts = new Map<string, number | null>();
  const pending = new Map<string, Promise<number | null>>();
  // Separate keys for the encrypted local cache and its opaque per-password tags.
  const material = vaultKey ? hkdf(base64ToBytes(vaultKey), account, 'nodewarden.password-health.v1', 96) : null;
  let scannedAt: number | null = null;
  const ready = (async () => {
    const keys = await material;
    const saved = !manual && keys && readCache(account);
    if (saved && keys && saved.startsWith('2.')) {
      try {
        const bytes = await decryptBw(saved, keys.slice(0, 32), keys.slice(32, 64));
        const data = JSON.parse(new TextDecoder().decode(bytes));
        if (Number.isFinite(data.time) && dayOf(data.time) === day && Array.isArray(data.entries)) {
          for (const [id, count] of data.entries) {
            if (typeof id === 'string' && Number.isSafeInteger(count) && count >= 0) counts.set(id, count);
          }
          scannedAt = data.time;
        }
      } catch { counts.clear(); }
    }
    return crypto.subtle.importKey('raw', keys ? keys.slice(64) : crypto.getRandomValues(new Uint8Array(32)),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  })();
  async function tag(hash: string) {
    const bytes = await crypto.subtle.sign('HMAC', await ready, new TextEncoder().encode(hash));
    return String.fromCharCode(...new Uint8Array(bytes));
  }
  async function persist(time: number, signal: AbortSignal) {
    const keys = await material;
    if (!keys || signal.aborted) return;
    const entries = [...counts].filter(([, count]) => count !== null);
    const bytes = new TextEncoder().encode(JSON.stringify({ time, entries }));
    const encrypted = await encryptBw(bytes, keys.slice(0, 32), keys.slice(32, 64));
    if (!signal.aborted && !controller.signal.aborted) localStorage.setItem(storageKey(account), encrypted);
  }
  async function lookup(hash: string, id: string) {
    if (counts.has(id)) return counts.get(id)!;
    const active = pending.get(id);
    if (active) return active;
    const request = checkPasswordHashLeaked(hash, fetch, controller.signal).catch(() => null);
    pending.set(id, request);
    const count = await request;
    pending.delete(id);
    counts.set(id, count);
    return count;
  }
  return { controller, tag, counts, lookup, day, persist, ready, get scannedAt() { return scannedAt; } };
}

export function getPasswordSecurityState(account: string) {
  return owner === account ? state : initial;
}

export function subscribePasswordSecurityState(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function setSecurityFilter(filter: PasswordSecurityFilter) {
  publish({ filter });
}

export function syncPasswordSecurity(account: string, ciphers: Cipher[], manual = false, vaultKey?: string) {
  if (owner !== account) {
    clearPasswordSecurityCache();
    owner = account;
  }
  const due = scan?.day !== dayOf(Date.now());
  if (!manual && !scan && !vaultKey) return;
  if (manual || due || !scan) {
    scan?.controller.abort();
    scan = createScan(account, vaultKey, manual);
  } else if (lastInput.has(ciphers)) return;

  const current = scan;
  run?.abort();
  const controller = new AbortController();
  run = controller;
  lastInput = new WeakSet([ciphers]);
  publish({ scanning: true, total: ciphers.filter(isEligibleCipher).length, scanError: false,
    ...(manual || due ? { report: null, scannedAt: null } : {}),
  });
  void current.ready.then(() => inspectVaultPasswordSecurity(ciphers, undefined, fetch, controller.signal, {
    tag: current.tag,
    counts: current.counts,
    lookup: current.lookup,
    onPartial(report) {
      if (run === controller) publish({ report });
    },
  })).then(async report => {
    if (run !== controller) return;
    const scannedAt = current.scannedAt ?? state.scannedAt ?? Date.now();
    await current.persist(scannedAt, controller.signal).catch(() => { /* Memory-only if storage is full or blocked. */ });
    if (run === controller) publish({ report, scannedAt, scanning: false });
  }).catch(() => {
    if (run === controller) publish({ scanError: true, scanning: false });
  });
}

export function clearPasswordSecurityCache(): void {
  run?.abort();
  scan?.controller.abort();
  run = scan = undefined;
  owner = '';
  lastInput = new WeakSet();
  publish(initial);
}

// First visit starts the checks. Later unlocks can refresh them even on other routes.
export function watchDailyPasswordSecurity(account: string, vaultKey: string, ciphers: Cipher[]) {
  function checkDue() {
    if (owner === account && scan?.day === dayOf(Date.now())) return;
    if ((owner === account && scan) || readCache(account)) syncPasswordSecurity(account, ciphers, false, vaultKey);
  }
  function retryUnavailable() {
    if (owner !== account || !scan || state.scanning || !state.report?.unavailableCount) return;
    for (const [id, count] of scan.counts) if (count === null) scan.counts.delete(id);
    lastInput = new WeakSet();
    syncPasswordSecurity(account, ciphers, false, vaultKey);
  }
  checkDue();
  const timer = window.setInterval(checkDue, 60_000);
  document.addEventListener('visibilitychange', checkDue);
  window.addEventListener('online', retryUnavailable);
  return () => {
    window.clearInterval(timer);
    document.removeEventListener('visibilitychange', checkDue);
    window.removeEventListener('online', retryUnavailable);
  };
}
