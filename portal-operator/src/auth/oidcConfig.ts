import { UserManager } from 'oidc-client-ts';
import type { UserManagerSettings } from 'oidc-client-ts';

const authority = import.meta.env.VITE_OIDC_AUTHORITY as string | undefined;
// `||` not `??`: the Dockerfile's `ARG X` / `ENV X=${X}` pattern bakes an
// empty string (not undefined) into import.meta.env when a build arg is
// omitted, and `??` only falls back on null/undefined — it lets `""` through.
const clientId = (import.meta.env.VITE_OIDC_CLIENT_ID as string | undefined) || 'vdi-portal';

// The console is served under vite's `base` ('/operator/', trailing slash
// included), so its callback paths are prefixed. Unlike portal-frontend, the
// defaults here cannot be bare '/callback' — that path belongs to the user
// portal and the callback would land in the wrong SPA.
const base = import.meta.env.BASE_URL;

const redirectUri =
  (import.meta.env.VITE_OIDC_REDIRECT_URI as string | undefined) ||
  `${window.location.origin}${base}callback`;

export const isLocalMode = !authority;

const silentRedirectUri =
  (import.meta.env.VITE_OIDC_SILENT_REDIRECT_URI as string | undefined) ||
  `${window.location.origin}${base}silent-renew`;

const settings: UserManagerSettings = {
  authority: authority ?? '',
  client_id: clientId,
  redirect_uri: redirectUri,
  response_type: 'code',
  scope: 'openid profile email',
  automaticSilentRenew: true,
  silent_redirect_uri: silentRedirectUri,
};

export const userManager = isLocalMode ? null : new UserManager(settings);
