// Remote attachments are consumed sequentially during restore. Keep at most one
// bounded look-ahead window, never every attachment read since the job began.
export const MAX_RESTORE_PREFETCH_FILES = 40;
export const MAX_RESTORE_PREFETCH_BYTES = 4 * 1024 * 1024;

export interface AttachmentReadSpec {
  blobName: string;
  sizeBytes: number;
}

export function createAttachmentReader(
  downloadBatch: (names: string[]) => Promise<Map<string, Uint8Array>>,
  downloadOne: (name: string) => Promise<Uint8Array | null>
) {
  let plan: AttachmentReadSpec[] = [];
  let cursor = 0;
  let batchAvailable = true;
  const pending = new Map<string, Uint8Array | null>();

  return {
    prepare(entries: AttachmentReadSpec[]): void {
      plan = entries;
      cursor = 0;
      pending.clear();
      batchAvailable = true;
    },
    async loadAttachment(name: string): Promise<Uint8Array | null> {
      // Only batch sequential reads. Reordering or bypassing preparation is safe.
      if (plan[cursor]?.blobName !== name || !batchAvailable) {
        pending.clear();
        return downloadOne(name);
      }
      const start = cursor++;
      if (!pending.has(name)) {
        pending.clear();
        const names: string[] = [];
        let total = 0;
        for (let i = start; i < plan.length && names.length < MAX_RESTORE_PREFETCH_FILES; i++) {
          const entry = plan[i];
          if (!Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes <= 0
              || total + entry.sizeBytes > MAX_RESTORE_PREFETCH_BYTES) break;
          names.push(entry.blobName);
          total += entry.sizeBytes;
        }
        if (names.length < 2) return downloadOne(name);
        try {
          const results = await downloadBatch(names);
          for (const key of names) pending.set(key, results.get(key) ?? null);
        } catch {
          // Inaccurate old metadata or unavailable batching: don't repeatedly
          // fetch and discard the same look-ahead window.
          batchAvailable = false;
          return downloadOne(name);
        }
      }
      const bytes = pending.get(name) ?? null;
      pending.delete(name);
      return bytes;
    },
  };
}
