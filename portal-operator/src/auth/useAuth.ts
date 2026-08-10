import { useCallback, useEffect, useState } from 'react';
import { User } from 'oidc-client-ts';
import { isLocalMode, userManager } from './oidcConfig';

export function useAuth(localUserId: string) {
  const [user, setUser] = useState<User | null>(null);
  // True until the first getUser() resolves, so callers can defer API calls
  // that need getToken() and avoid sending an empty bearer token.
  const [loading, setLoading] = useState(!isLocalMode);

  useEffect(() => {
    if (isLocalMode || !userManager) {
      setLoading(false);
      return;
    }

    userManager.getUser().then((u) => {
      setUser(u);
      setLoading(false);
    });

    const onUserLoaded = (u: User) => setUser(u);
    const onUserUnloaded = () => setUser(null);

    userManager.events.addUserLoaded(onUserLoaded);
    userManager.events.addUserUnloaded(onUserUnloaded);

    return () => {
      userManager!.events.removeUserLoaded(onUserLoaded);
      userManager!.events.removeUserUnloaded(onUserUnloaded);
    };
  }, []);

  const login = useCallback(() => {
    userManager?.signinRedirect();
  }, []);

  const logout = useCallback(() => {
    userManager?.signoutRedirect();
  }, []);

  const handleCallback = useCallback(async () => {
    if (!userManager) return;
    const u = await userManager.signinRedirectCallback();
    setUser(u);
    return u;
  }, []);

  // Returns the access token for API calls. In local mode, returns the mock token.
  const getToken = useCallback((): string => {
    if (isLocalMode) return `mock-token-${localUserId}`;
    return user?.id_token ?? user?.access_token ?? '';
  }, [user, localUserId]);

  const isAuthenticated = isLocalMode || !!user;

  // Effective user ID: OIDC subject in auth mode, localStorage value in local mode.
  // Must match what OIDCAuthMiddleware sets in context (claims.Subject).
  const userId = isLocalMode ? localUserId : (user?.profile?.sub ?? localUserId);

  return { user, userId, isAuthenticated, loading, login, logout, handleCallback, getToken };
}
