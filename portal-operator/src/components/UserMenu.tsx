import { useEffect, useRef, useState } from 'react';
import { initialsOf } from '../lib/initials';

/**
 * Identity of the signed-in operator as served by `GET /api/v1/operator/whoami`.
 * `username` is the sanitized POSIX-style login, `displayName` the
 * IdP-provided human-readable name, `uid`/`gid` the POSIX identity. Optional
 * fields (`email`, `picture`, `uid`, `gid`) are absent when the IdP did not
 * supply them. This is a deliberate duplicate of the user portal's UserMenu
 * (ADR-05: the two bundles must never import across projects).
 */
export interface UserIdentity {
  userId: string;
  username: string;
  displayName: string;
  email?: string;
  picture?: string;
  uid?: number;
  gid?: number;
}

/**
 * Header profile menu (Story: "afficher les informations du profil
 * utilisateur"). Renders the operator's avatar — or their initials when the
 * IdP provided no picture claim — and, on click, a dropdown with the complete
 * profile: login, display name, email, uid and gid.
 *
 * The trigger keeps the `operator-identity` id the e2e specs select by.
 */
export default function UserMenu({ identity }: { identity: UserIdentity }) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  // Close on outside pointer-down and on Escape; the button itself toggles.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const displayName = identity.displayName || identity.username || identity.userId;
  const login = identity.username || identity.userId;

  const rows: { label: string; value: string }[] = [];
  rows.push({ label: 'Login', value: login });
  if (identity.displayName) rows.push({ label: 'Nom', value: identity.displayName });
  if (identity.email) rows.push({ label: 'Email', value: identity.email });
  if (typeof identity.uid === 'number') rows.push({ label: 'UID', value: String(identity.uid) });
  if (typeof identity.gid === 'number') rows.push({ label: 'GID', value: String(identity.gid) });

  return (
    <div className="user-menu" ref={rootRef}>
      <button
        id="operator-identity"
        className="user-menu-trigger"
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Profil de ${displayName}`}
        title={displayName}
        onClick={() => setOpen((o) => !o)}
      >
        {identity.picture ? (
          <img
            className="user-avatar user-avatar-image"
            src={identity.picture}
            alt=""
            // The avatar URL is IdP-controlled; never leak the console origin
            // (or any query string) to a third-party avatar host.
            referrerPolicy="no-referrer"
          />
        ) : (
          <div className="user-avatar">{initialsOf(identity)}</div>
        )}
      </button>

      {open && (
        <div className="user-menu-dropdown" role="menu" aria-label={`Profil de ${displayName}`}>
          <div className="user-menu-header">
            <div className="user-menu-name">{displayName}</div>
            <div className="user-menu-login">{login}</div>
          </div>
          {rows.map((row) => (
            <div key={row.label} className="user-menu-row">
              <span className="user-menu-label">{row.label}</span>
              <span className="user-menu-value">{row.value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
