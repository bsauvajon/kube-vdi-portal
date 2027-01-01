/** Pure helpers behind the operator recordings view (no DOM, no React). */

/** ISO date → the value an `<input type="date">` expects (UTC day). */
export function toDateInput(iso?: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().slice(0, 10);
}

export interface RecordingsQuery {
  userId?: string;
  session?: string;
  /** `YYYY-MM-DD`, as sent by an `<input type="date">`. */
  from?: string;
  /** `YYYY-MM-DD`, as sent by an `<input type="date">`. */
  to?: string;
  limit?: number;
  pageToken?: string;
}

/**
 * Builds the query string of `GET /api/v1/operator/recordings` from the view
 * filters: blank filters are omitted, the day-granular dates are expanded to
 * inclusive RFC3339 bounds (00:00:00Z / 23:59:59Z), and the page token is only
 * present when loading a further page.
 */
export function buildRecordingsQuery(params: RecordingsQuery): URLSearchParams {
  const query = new URLSearchParams();
  if (params.limit !== undefined) query.set('limit', String(params.limit));
  if (params.userId?.trim()) query.set('userId', params.userId.trim());
  if (params.session?.trim()) query.set('session', params.session.trim());
  if (params.from) query.set('from', new Date(`${params.from}T00:00:00Z`).toISOString());
  if (params.to) query.set('to', new Date(`${params.to}T23:59:59Z`).toISOString());
  if (params.pageToken) query.set('pageToken', params.pageToken);
  return query;
}
