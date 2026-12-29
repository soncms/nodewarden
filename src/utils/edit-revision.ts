export function nextEditRevision(previous: string): string {
  const parsed = Date.parse(previous);
  return new Date(Number.isFinite(parsed) ? Math.max(Date.now(), parsed + 1) : Date.now()).toISOString();
}
