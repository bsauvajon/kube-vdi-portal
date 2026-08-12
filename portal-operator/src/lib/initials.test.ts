import { describe, expect, it } from 'vitest';
import { initialsOf } from './initials';

describe('initialsOf', () => {
  it('builds initials from first and last name parts', () => {
    expect(initialsOf({ displayName: 'Alice Martin', username: 'alice', userId: 'CgVhbGljZQ' })).toBe('AM');
    expect(initialsOf({ displayName: 'Jean-Baptiste Dupont', username: 'jb', userId: 'x' })).toBe('JD');
  });

  it('takes the first two characters of a single-part name', () => {
    expect(initialsOf({ displayName: 'alice', username: 'alice', userId: 'x' })).toBe('AL');
    expect(initialsOf({ displayName: 'demo', username: 'demo', userId: 'demo' })).toBe('DE');
  });

  it('falls back to username then userId when displayName is absent', () => {
    expect(initialsOf({ displayName: '', username: 'sophie', userId: 'uuid-1' })).toBe('SO');
    expect(initialsOf({ displayName: '', username: '', userId: 'bob' })).toBe('BO');
  });

  it('returns a placeholder when nothing is usable', () => {
    expect(initialsOf({ displayName: '', username: '', userId: '' })).toBe('?');
  });

  it('normalises the case of the initials', () => {
    expect(initialsOf({ displayName: 'alice martin', username: 'alice', userId: 'x' })).toBe('AM');
    expect(initialsOf({ displayName: 'ALICE MARTIN', username: 'alice', userId: 'x' })).toBe('AM');
  });
});
