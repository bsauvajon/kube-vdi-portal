import { describe, expect, it } from 'vitest';
import { buildRecordingsQuery, toDateInput } from './recordings';

describe('buildRecordingsQuery', () => {
  it('always sends the page size and omits blank filters', () => {
    const query = buildRecordingsQuery({ limit: 50, userId: '  ', session: '' });
    expect(query.toString()).toBe('limit=50');
  });

  it('trims the user and session filters and keeps the page token only when given', () => {
    const query = buildRecordingsQuery({
      limit: 50,
      userId: ' alice ',
      session: ' s1 ',
      pageToken: 'recordings/vdi-abc/s1/s1-1798065964.mp4',
    });
    expect(query.get('userId')).toBe('alice');
    expect(query.get('session')).toBe('s1');
    expect(query.get('pageToken')).toBe('recordings/vdi-abc/s1/s1-1798065964.mp4');

    const first = buildRecordingsQuery({ limit: 50, userId: 'alice' });
    expect(first.get('pageToken')).toBeNull();
  });

  it('expands the day-granular filters to inclusive RFC3339 bounds', () => {
    const query = buildRecordingsQuery({ limit: 50, from: '2026-12-28', to: '2026-12-29' });
    expect(query.get('from')).toBe('2026-12-28T00:00:00.000Z');
    expect(query.get('to')).toBe('2026-12-29T23:59:59.000Z');
  });

  it('ignores empty date filters', () => {
    const query = buildRecordingsQuery({ limit: 50, from: '', to: '' });
    expect(query.get('from')).toBeNull();
    expect(query.get('to')).toBeNull();
  });
});

describe('toDateInput', () => {
  it('formats an ISO timestamp as the YYYY-MM-DD an <input type="date"> expects', () => {
    expect(toDateInput('2026-12-28T12:34:56Z')).toBe('2026-12-28');
  });

  it('returns an empty string for absent or unparsable dates', () => {
    expect(toDateInput('')).toBe('');
    expect(toDateInput(undefined)).toBe('');
    expect(toDateInput('not-a-date')).toBe('');
  });
});
