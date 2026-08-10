import { useEffect, useRef, useState, type ReactNode } from 'react';
import { isLocalMode, userManager } from './oidcConfig';

export default function LoginGate({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(isLocalMode);
  const [error, setError] = useState<string | null>(null);
  // Guards against a redirect loop: userUnloaded can fire repeatedly (e.g. a
  // silent-renew failure unloads the user on every retry), and without this
  // guard each occurrence would kick off another signinRedirect() full-page nav.
  const redirectingRef = useRef(false);

  useEffect(() => {
    if (isLocalMode || !userManager) return;

    const redirectToLogin = () => {
      if (redirectingRef.current) return;
      redirectingRef.current = true;
      userManager!.signinRedirect().catch(err => {
        redirectingRef.current = false;
        setError(String(err));
      });
    };

    userManager.getUser().then(u => {
      if (!u || u.expired) {
        return redirectToLogin();
      }
      setReady(true);
    }).catch(err => {
      console.error('OIDC error:', err);
      setError(String(err));
    });

    const onLoaded = () => setReady(true);
    const onUnloaded = () => {
      setReady(false);
      redirectToLogin();
    };

    userManager.events.addUserLoaded(onLoaded);
    userManager.events.addUserUnloaded(onUnloaded);
    return () => {
      userManager!.events.removeUserLoaded(onLoaded);
      userManager!.events.removeUserUnloaded(onUnloaded);
    };
  }, []);

  if (error) {
    return (
      <div style={{ color: '#fff', padding: '2rem', fontFamily: 'monospace' }}>
        <p>Erreur OIDC : {error}</p>
        <button onClick={() => userManager?.signinRedirect()} style={{ marginTop: '1rem', padding: '0.5rem 1rem' }}>
          Réessayer
        </button>
      </div>
    );
  }

  if (!ready) {
    return (
      <div style={{ color: '#aaa', padding: '2rem', fontFamily: 'monospace' }}>
        Connexion en cours…
      </div>
    );
  }

  return <>{children}</>;
}
