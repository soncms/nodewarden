import { getVaultRevisionDate } from './auth';
import { clearCachedVaultCoreSnapshot, loadCachedVaultCoreSnapshot, saveCachedVaultCoreSnapshot, type VaultCoreSnapshot } from '../vault-cache';
import { parseJson, type AuthedFetch } from './shared';

interface SnapshotRecord { revisionStamp: number; snapshot: VaultCoreSnapshot }
interface SyncState { session: symbol; memory?: SnapshotRecord; pending?: Promise<VaultCoreSnapshot> }
const states = new Map<string, SyncState>();

function stateFor(key: string): SyncState {
  let state = states.get(key);
  if (!state) { state = { session: Symbol() }; states.set(key, state); }
  return state;
}

function normalizeSnapshot(body: Partial<VaultCoreSnapshot> | null): VaultCoreSnapshot {
  if (!Array.isArray(body?.ciphers) || !Array.isArray(body.folders)) throw new Error('Invalid vault sync response');
  return { ciphers: body.ciphers, folders: body.folders, sends: Array.isArray(body.sends) ? body.sends : [] };
}

export async function getCachedVaultCoreSnapshot(cacheKey: string): Promise<VaultCoreSnapshot | null> {
  const key = cacheKey.trim();
  if (!key) return null;
  const state = stateFor(key);
  if (!state.memory) {
    const cached = await loadCachedVaultCoreSnapshot(key);
    // Logout, a mutation or a network sync may have won while IndexedDB was reading.
    if (cached && !state.memory && states.get(key) === state) state.memory = cached;
  }
  return states.get(key)?.memory?.snapshot ?? null;
}

export async function invalidateVaultCoreSyncSnapshot(cacheKey: string): Promise<void> {
  const key = cacheKey.trim();
  if (!key) return;
  states.delete(key);
  await clearCachedVaultCoreSnapshot(key);
}

// A local edit or individual notification cannot attest to the WHOLE account
// revision. Keep the edited encrypted vault offline, but validate via full sync.
export async function savePatchedVaultCoreSnapshot(cacheKey: string, snapshot: VaultCoreSnapshot): Promise<void> {
  const key = cacheKey.trim();
  if (!key) return;
  states.set(key, { session: stateFor(key).session, memory: { revisionStamp: 0, snapshot } });
  await saveCachedVaultCoreSnapshot(key, 0, snapshot);
}

export async function loadVaultCoreSyncSnapshot(authedFetch: AuthedFetch, cacheKey: string): Promise<VaultCoreSnapshot> {
  const key = cacheKey.trim();
  if (!key) return { ciphers: [], folders: [], sends: [] };
  const state = stateFor(key);
  if (state.pending) return state.pending;

  // Join or start a fresh sync after a patch, but never retry across logout.
  const replacement = (): Promise<VaultCoreSnapshot> | undefined => {
    const current = states.get(key);
    if (current === state) return;
    if (current?.session !== state.session) throw new DOMException('Vault state changed', 'AbortError');
    return loadVaultCoreSyncSnapshot(authedFetch, key);
  };
  const request = (async () => {
    try {
      const revisionStamp = await getVaultRevisionDate(authedFetch);
      if (!state.memory && states.get(key) === state) await getCachedVaultCoreSnapshot(key);
      const newer = replacement();
      if (newer) return newer;
      if (state.memory?.revisionStamp === revisionStamp) return state.memory.snapshot;

      // Domain rules have a dedicated settings endpoint and are not part of this snapshot.
      const resp = await authedFetch('/api/sync?excludeDomains=true', {
        cache: 'no-store', headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache' },
      });
      if (!resp.ok) throw new Error('Failed to load vault');
      const snapshot = normalizeSnapshot(await parseJson<Partial<VaultCoreSnapshot>>(resp));
      const latest = replacement();
      if (latest) return latest;
      state.memory = { revisionStamp, snapshot };
      void saveCachedVaultCoreSnapshot(key, revisionStamp, snapshot);
      return snapshot;
    } catch (error) {
      if ((error as Error)?.name === 'AbortError') throw error;
      const newer = replacement();
      if (newer) return newer;
      const cached = await getCachedVaultCoreSnapshot(key);
      const latest = replacement();
      if (latest) return latest;
      if (cached) return cached;
      throw error;
    }
  })();
  state.pending = request;
  try { return await request; }
  finally { if (state.pending === request) delete state.pending; }
}
