import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { ApiError, operatorFetch } from '../lib/api';
import { isLocalMode, userManager } from './oidcConfig';

/** Shape of `GET /api/v1/operator/whoami`'s `data` envelope. */
export interface OperatorIdentity {
  userId: string;
  username: string;
  displayName: string;
  email?: string;
  emailVerified?: boolean;
  picture?: string;
  uid?: number;
  gid?: number;
  isOperator: boolean;
}

type Probe =
  | { state: 'loading' }
  | { state: 'operator'; identity: OperatorIdentity }
  | { state: 'denied' }
  | { state: 'expired' }
  | { state: 'error'; message: string };

/**
 * Authorisation gate. It probes the backend once and renders its children only
 * for a confirmed operator — a non-operator gets the refusal screen and the
 * console fires no further API call (AC5).
 *
 * The check is deliberately server-side: the bundle carries no role logic of its
 * own, so there is nothing here a user could flip client-side to reveal a view.
 */
export default function OperatorGate({
  children,
}: {
  children: (identity: OperatorIdentity) => ReactNode;
}) {
  const [probe, setProbe] = useState<Probe>({ state: 'loading' });
  // StrictMode double-invokes effects in dev; without this the whoami probe
  // would fire twice on every mount.
  const inFlightRef = useRef(false);

  const runProbe = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setProbe({ state: 'loading' });
    try {
      const identity = await operatorFetch<OperatorIdentity>('/api/v1/operator/whoami');
      setProbe({ state: 'operator', identity });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        // Authenticated, but not an operator — the refusal screen is correct.
        setProbe({ state: 'denied' });
      } else if (err instanceof ApiError && err.status === 401) {
        // Not authenticated at all: an expired token or a failed silent renew.
        // Showing "réservé aux opérateurs" here would lie to a legitimate
        // operator and leave them no way back in, so re-run the login flow.
        if (!isLocalMode && userManager) {
          void userManager.signinRedirect();
        }
        setProbe({ state: 'expired' });
      } else {
        setProbe({ state: 'error', message: err instanceof Error ? err.message : String(err) });
      }
    } finally {
      inFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    void runProbe();
  }, [runProbe]);

  if (probe.state === 'loading') {
    return (
      <div className="app-container" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <p style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
          Vérification des droits d'exploitation…
        </p>
      </div>
    );
  }

  if (probe.state === 'expired') {
    return (
      <div className="app-container" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <div className="card-panel" style={{ maxWidth: 480, textAlign: 'center' }}>
          <h1 className="panel-title" style={{ justifyContent: 'center' }}>
            Session expirée
          </h1>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', lineHeight: 1.5 }}>
            {isLocalMode
              ? "Le jeton local a été refusé par le serveur. Vérifiez la configuration opérateur du backend."
              : 'Reconnexion en cours…'}
          </p>
          {isLocalMode && (
            <button className="btn-primary" style={{ marginTop: 20 }} onClick={() => void runProbe()}>
              Réessayer
            </button>
          )}
        </div>
      </div>
    );
  }

  if (probe.state === 'error') {
    return (
      <div className="app-container" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <div className="card-panel" style={{ maxWidth: 480, textAlign: 'center' }}>
          <h1 className="panel-title" style={{ justifyContent: 'center' }}>
            Console indisponible
          </h1>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', lineHeight: 1.5 }}>
            Impossible de contacter le service d'exploitation. {probe.message}
          </p>
          <button className="btn-primary" style={{ marginTop: 20 }} onClick={() => void runProbe()}>
            Réessayer
          </button>
        </div>
      </div>
    );
  }

  if (probe.state === 'denied') {
    return (
      <div className="app-container" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <div className="card-panel" style={{ maxWidth: 480, textAlign: 'center' }}>
          <h1 className="panel-title" style={{ justifyContent: 'center' }}>
            Accès refusé
          </h1>
          <p id="operator-denied-message" style={{ color: 'var(--text-muted)', fontSize: '0.9rem', lineHeight: 1.5 }}>
            Accès réservé aux opérateurs. Contactez le support (helpdesk@corp.internal).
          </p>
          <button
            id="operator-denied-logout"
            className="btn-secondary"
            style={{ marginTop: 20 }}
            onClick={() => {
              if (isLocalMode) {
                window.location.reload();
                return;
              }
              void userManager?.signoutRedirect();
            }}
          >
            Se déconnecter
          </button>
        </div>
      </div>
    );
  }

  return <>{children(probe.identity)}</>;
}
