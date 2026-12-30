import type { Cipher } from '@/lib/types';

const PWNED_PASSWORDS_RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const MAX_CONCURRENT_BREACH_CHECKS = 5;
const MAX_CONCURRENT_LOCAL_HASHES = 16;
const COMMON_PASSWORDS = new Set([
  'password', 'password1', '123456', '12345678', '123456789', 'qwerty', 'abc123', 'letmein', 'welcome', 'iloveyou', 'admin', 'changeme',
]);

export interface PasswordBreachResult {
  count: number | null;
  available: boolean;
}

export interface PasswordSecurityItem {
  cipherId: string;
  exposedCount: number | null;
  pending: boolean;
  reusedCount: number;
  weak: boolean;
}

export interface PasswordSecurityReport {
  eligibleCount: number;
  checkedCount: number;
  exposedCount: number;
  reusedCount: number;
  weakCount: number;
  unavailableCount: number;
  items: PasswordSecurityItem[];
}

type Candidate = {
  cipherId: string;
  hash: string;
  weak: boolean;
};

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function isAbortError(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'name' in error && (error as { name?: string }).name === 'AbortError';
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const error = new Error('The operation was aborted.');
    error.name = 'AbortError';
    throw error;
  }
}

export async function sha1Password(password: string): Promise<string> {
  const input = new TextEncoder().encode(password);
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-1', input)));
}

function parseRangeResponse(text: string, suffix: string): number {
  for (const line of text.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator !== 35) continue;
    if (line.slice(0, separator).toUpperCase() !== suffix) continue;
    const count = Number.parseInt(line.slice(separator + 1), 10);
    return Number.isSafeInteger(count) && count > 0 ? count : 0;
  }
  return 0;
}

export async function checkPasswordHashLeaked(
  hash: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<number> {
  if (!/^[A-F0-9]{40}$/.test(hash)) throw new Error('Password hash is invalid.');
  throwIfAborted(signal);
  const controller = new AbortController();
  const timeout = globalThis.setTimeout(() => controller.abort(), 12_000);
  const onExternalAbort = () => controller.abort();
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) controller.abort();
  try {
    const response = await fetchImpl(`${PWNED_PASSWORDS_RANGE_URL}${hash.slice(0, 5)}`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`Pwned Passwords returned ${response.status}.`);
    return parseRangeResponse(await response.text(), hash.slice(5));
  } catch (error) {
    // External cancel (leave page / re-scan) must stay distinguishable from timeout/network failures.
    if (signal?.aborted) {
      const abortError = new Error('The operation was aborted.');
      abortError.name = 'AbortError';
      throw abortError;
    }
    if (isAbortError(error)) throw new Error('Pwned Passwords request timed out.');
    throw error;
  } finally {
    globalThis.clearTimeout(timeout);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function checkPasswordLeaked(
  password: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordBreachResult> {
  if (!password) return { count: 0, available: true };
  try {
    return { count: await checkPasswordHashLeaked(await sha1Password(password), fetchImpl, signal), available: true };
  } catch (error) {
    if (isAbortError(error) || signal?.aborted) throw error;
    return { count: null, available: false };
  }
}

function hasSimpleSequence(value: string): boolean {
  const normalized = value.toLowerCase();
  return ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'zyxwvutsrqponmlkjihgfedcba', 'qwertyuiop', 'poiuytrewq']
    .some((sequence) => sequence.includes(normalized) || normalized.includes(sequence.slice(0, 5)));
}

export function isWeakPassword(password: string, username: string = ''): boolean {
  const normalized = password.toLowerCase();
  const compactUsername = username.split('@')[0]?.trim().toLowerCase() || '';
  if (COMMON_PASSWORDS.has(normalized) || password.length < 10) return true;
  if (/^(.)\1+$/.test(password) || hasSimpleSequence(password)) return true;
  if (compactUsername.length >= 3 && normalized.includes(compactUsername)) return true;
  const classes = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length;
  return password.length < 14 && classes < 3;
}

export function isEligibleCipher(cipher: Cipher): boolean {
  return Number(cipher.type) === 1 && !cipher.deletedDate && !(cipher as { deletedAt?: string | null }).deletedAt && !!cipher.login?.decPassword;
}

async function mapWithConcurrency<T, R>(
  values: T[],
  limit: number,
  worker: (value: T) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;
  const run = async () => {
    while (true) {
      throwIfAborted(signal);
      const index = nextIndex;
      nextIndex += 1;
      if (index >= values.length) return;
      results[index] = await worker(values[index]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, values.length) }, run));
  return results;
}

export async function inspectVaultPasswordSecurity(
  ciphers: Cipher[],
  onProgress?: (checked: number, total: number) => void,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
  options?: {
    tag: (hash: string) => Promise<string>;
    counts: ReadonlyMap<string, number | null>;
    lookup: (hash: string, tag: string) => Promise<number | null>;
    onPartial: (report: PasswordSecurityReport) => void;
  },
): Promise<PasswordSecurityReport> {
  throwIfAborted(signal);
  const eligible = ciphers.filter(isEligibleCipher);
  // Reused credentials need one local digest, but weakness remains per login
  // (it also depends on the username). Drop the temporary plaintext index before I/O.
  const candidates: Candidate[] = await (async () => {
    const digests = new Map<string, Promise<string>>();
    return mapWithConcurrency(eligible, MAX_CONCURRENT_LOCAL_HASHES, async (cipher) => {
      const password = String(cipher.login?.decPassword || '');
      let digest = digests.get(password);
      if (!digest) {
        digest = sha1Password(password);
        digests.set(password, digest);
      }
      return {
        cipherId: cipher.id,
        hash: await digest,
        weak: isWeakPassword(password, String(cipher.login?.decUsername || '')),
      };
    }, signal);
  })();
  const candidatesByHash = new Map<string, Candidate[]>();
  for (const candidate of candidates) {
    const group = candidatesByHash.get(candidate.hash) || [];
    group.push(candidate);
    candidatesByHash.set(candidate.hash, group);
  }

  const exposureByHash = new Map<string, number | null>();
  let checked = 0;
  function buildReport(): PasswordSecurityReport {
    const items: PasswordSecurityItem[] = [];
    let exposedCount = 0, reusedCount = 0, weakCount = 0, unavailableCount = 0;
    for (const { cipherId, hash, weak } of candidates) {
      const count = exposureByHash.get(hash);
      const reused = candidatesByHash.get(hash)!.length;
      if (count === null) unavailableCount++;
      if (count) exposedCount++;
      if (reused > 1) reusedCount++;
      if (weak) weakCount++;
      if (count === null || count || reused > 1 || weak) {
        items.push({ cipherId, exposedCount: count ?? null, pending: count === undefined, reusedCount: reused, weak });
      }
    }
    items.sort((a, b) => ((b.exposedCount || 0) - (a.exposedCount || 0)) || (b.reusedCount - a.reusedCount)
      || Number(b.weak) - Number(a.weak) || a.cipherId.localeCompare(b.cipherId));
    return { eligibleCount: candidates.length, checkedCount: checked, exposedCount, reusedCount, weakCount, unavailableCount, items };
  }

  // Reconcile all cached results before publishing so an edit doesn't briefly
  // hide unrelated exposures or show the old password's result on the new one.
  const hashes = [...candidatesByHash.keys()];
  const tags = new Map<string, string>();
  if (options) {
    await mapWithConcurrency(hashes, MAX_CONCURRENT_LOCAL_HASHES, async hash => {
      const tag = await options.tag(hash);
      tags.set(hash, tag);
      const cached = options.counts.get(tag);
      if (cached !== undefined) {
        exposureByHash.set(hash, cached);
        checked += candidatesByHash.get(hash)!.length;
      }
    }, signal);
    throwIfAborted(signal);
    if (checked < candidates.length) options.onPartial(buildReport());
  }
  let lastUpdate = Date.now();
  const missing = hashes.filter(hash => !exposureByHash.has(hash));
  await mapWithConcurrency(missing, MAX_CONCURRENT_BREACH_CHECKS, async (hash) => {
    let count: number | null;
    try {
      count = await (options ? options.lookup(hash, tags.get(hash)!) : checkPasswordHashLeaked(hash, fetchImpl, signal));
    } catch (error) {
      if (isAbortError(error) || signal?.aborted) throw error;
      count = null;
    }
    throwIfAborted(signal);
    exposureByHash.set(hash, count);
    checked += candidatesByHash.get(hash)!.length;
    onProgress?.(checked, candidates.length);
    if (options && checked < candidates.length && Date.now() - lastUpdate >= 250) {
      lastUpdate = Date.now();
      options.onPartial(buildReport());
    }
  }, signal);
  throwIfAborted(signal);
  return buildReport();
}
