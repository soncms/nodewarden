// When one item matches several groups, preserve the existing first lexical
// signature rule. Numeric indices are stable across filtering and never reused.
export function indexDuplicateGroups(byId: Map<string, string[]>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const signatures of byId.values()) {
    for (const signature of signatures) counts.set(signature, (counts.get(signature) || 0) + 1);
  }
  const groupById = new Map<string, string>();
  const groups = new Set<string>();
  for (const [id, signatures] of byId) {
    let key: string | undefined;
    for (const signature of signatures) {
      if (counts.get(signature)! >= 2 && (key === undefined || signature < key)) key = signature;
    }
    if (key !== undefined) { groupById.set(id, key); groups.add(key); }
  }
  const indices = new Map(Array.from(groups).sort().map((key, i) => [key, i]));
  return new Map(Array.from(groupById, ([id, key]) => [id, indices.get(key)!]));
}

export function sortDuplicateGroupMembers<T extends { id: string }>(
  items: T[], groups: ReadonlyMap<string, number>, nameOf: (id: string) => string, names: Intl.Collator
): T[] {
  const min = new Map<number, string>();
  for (const item of items) {
    const group = groups.get(item.id)!;
    const name = nameOf(item.id), current = min.get(group);
    if (current === undefined || names.compare(name, current) < 0) min.set(group, name);
  }
  return items.sort((a, b) => {
    const ga = groups.get(a.id)!, gb = groups.get(b.id)!;
    return ga === gb
      ? names.compare(nameOf(a.id), nameOf(b.id)) || a.id.localeCompare(b.id)
      : names.compare(min.get(ga)!, min.get(gb)!) || ga - gb;
  });
}
