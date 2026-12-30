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

// Cache only session-keyed tags and counts. No passwords or reusable SHA-1
// digests are kept in the report, browser storage or the lookup cache.
function createScan() {
  const controller = new AbortController();
  const key = crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const counts = new Map<string, number | null>();
  const pending = new Map<string, Promise<number | null>>();
  async function tag(hash: string) {
    const bytes = await crypto.subtle.sign('HMAC', await key, new TextEncoder().encode(hash));
    return String.fromCharCode(...new Uint8Array(bytes));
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
  return { controller, tag, counts, lookup };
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

export function syncPasswordSecurity(account: string, ciphers: Cipher[], manual = false) {
  if (owner !== account) {
    clearPasswordSecurityCache();
    owner = account;
  }
  if (manual) {
    scan?.controller.abort();
    scan = createScan();
  } else if (!scan || lastInput.has(ciphers)) return;

  const current = scan;
  run?.abort();
  const controller = new AbortController();
  run = controller;
  lastInput = new WeakSet([ciphers]);
  publish({ scanning: true, total: ciphers.filter(isEligibleCipher).length, scanError: false,
    ...(manual ? { report: null, scannedAt: null } : {}),
  });
  void inspectVaultPasswordSecurity(ciphers, undefined, fetch, controller.signal, {
    tag: current.tag,
    counts: current.counts,
    lookup: current.lookup,
    onPartial(report) {
      if (run === controller) publish({ report });
    },
  }).then(report => {
    if (run !== controller) return;
    publish({ report, scannedAt: manual || !state.scannedAt ? Date.now() : state.scannedAt, scanning: false });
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
