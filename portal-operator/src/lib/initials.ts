/**
 * Computes avatar fallback initials from a display name, falling back to the
 * login then the userId. "Alice Martin" → "AM", "alice" → "AL". Exported for
 * unit tests. Deliberately duplicated from the user portal (ADR-05: the two
 * bundles must never import across projects).
 */
export function initialsOf(identity: {
  displayName: string;
  username: string;
  userId: string;
}): string {
  const source = identity.displayName || identity.username || identity.userId || '';
  const parts = source.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}
