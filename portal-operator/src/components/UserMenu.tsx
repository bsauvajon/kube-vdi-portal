import { useEffect, useRef, useState } from 'react';
import { initialsOf } from '../lib/initials';

/**
 * Identity of the signed-in operator as served by `GET /api/v1/operator/whoami`.
 * `username` is the sanitized POSIX-style login, `displayName` the
 * IdP-provided human-readable name, `uid`/`gid` the POSIX identity. Optional
 * fields (`email`, `picture`, `uid`, `gid`) are absent when the server never
 * set them — no claim on the token, or an auth source that cannot vouch for
 * them (only a signature-verified token publishes email and picture). This
 * is a deliberate duplicate of the user portal's UserMenu (ADR-05: the two
 * bundles must never import across projects).
 */
export interface UserIdentity {
  userId: string;
  username: string;
  displayName: string;
  email?: string;
  emailVerified?: boolean;
  picture?: string;
  uid?: number;
  gid?: number;
}

/**
 * Header profile menu (Story: "afficher les informations du profil
 * utilisateur"). Renders the operator's avatar — or their initials when the
 * IdP provided no picture claim, or the avatar URL fails to load — and, on
 * click, a dialog with the complete profile: login, display name, email and
 * uid/gid.
 *
 * The trigger keeps the `operator-identity` id stable for anyone selecting by
 * id in the future; no spec in this repo currently references it.
 */
export default function UserMenu({ identity }: { identity: UserIdentity }) {
  const [open, setOpen] = useState(false);
  const [imgFailed, setImgFailed] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  // Close on outside pointer-down and on Escape; the button itself toggles.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        // Restore focus to the trigger so a keyboard user doesn't lose their
        // place in the header after Escape closes the dialog.
        triggerRef.current?.focus();
      }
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
  if (identity.email) {
    rows.push({ label: 'Email', value: identity.email + (identity.emailVerified ? '' : ' (non vérifié)') });
  }
  if (typeof identity.uid === 'number') rows.push({ label: 'UID', value: String(identity.uid) });
  if (typeof identity.gid === 'number') rows.push({ label: 'GID', value: String(identity.gid) });

  return (
    <div className="user-menu" ref={rootRef}>
      <button
        ref={triggerRef}
        id="operator-identity"
        className="user-menu-trigger"
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={`Profil de ${displayName}`}
        title={displayName}
        onClick={() => setOpen((o) => !o)}
      >
        {identity.picture && !imgFailed ? (
          <img
            className="user-avatar user-avatar-image"
            src={identity.picture}
            alt=""
            // The avatar URL is IdP-controlled; never leak the console origin
            // (or any query string) to a third-party avatar host.
            referrerPolicy="no-referrer"
            onError={() => setImgFailed(true)}
          />
        ) : (
          <div className="user-avatar">{initialsOf(identity)}</div>
        )}
      </button>

      {open && (
        <div className="user-menu-dropdown" role="dialog" aria-label={`Profil de ${displayName}`}>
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
