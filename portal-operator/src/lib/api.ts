import { isLocalMode, userManager } from '../auth/oidcConfig';

/** Error thrown by {@link operatorFetch} for any non-2xx response. */
export class ApiError extends Error {
  /** The backend's `error.code` (e.g. `FORBIDDEN`), or `HTTP_<status>` when the body isn't an envelope. */
  readonly code: string;
  readonly status: number;
  /**
   * The whole `error` envelope, for the handlers that need more than a code and
   * a message — e.g. the `state` a 409 CASE_ALREADY_DECIDED carries so the
   * console can name what the case actually became.
   */
  readonly details: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/**
 * Resolves the bearer token for API calls. Mirrors `useAuth().getToken()` but as
 * a plain function, so non-component code can call the API too.
 *
 * In local mode the backend accepts `mock-token-<subject>`; that subject must be
 * listed in OPERATOR_SUBJECTS for the operator routes to answer anything but 403.
 */
export async function getToken(): Promise<string> {
  if (isLocalMode) {
    return `mock-token-${localStorage.getItem('vdi_user_id') || 'demo'}`;
  }
  const user = await userManager?.getUser();
  return user?.id_token ?? user?.access_token ?? '';
}

/**
 * Shared request path for every operator API call: injects the bearer token,
 * turns error envelopes into a typed {@link ApiError}, and unwraps the `data`
 * envelope. Returns both `data` and any top-level flags (e.g. `truncated`) so
 * single helpers stay thin; {@link operatorFetch} drops the flags and
 * {@link operatorFetchEnvelope} forwards them.
 *
 * Stories 7.2–7.5 must route their calls through here rather than growing the
 * per-call `fetch` duplication the user portal accumulated.
 */
async function operatorRequest<T = unknown>(
  path: string,
  init?: RequestInit
): Promise<{ data: T; truncated?: boolean; nextToken?: string }> {
  const token = await getToken();

  const headers = new Headers(init?.headers);
  headers.set('Authorization', `Bearer ${token}`);
  if (init?.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  // Deliberately no X-User-Id header: the backend only honours it in local mode
  // and it is client-controlled, so it must never be part of an operator call.

  const response = await fetch(path, { ...init, headers });

  const raw = await response.text();
  let parsed: unknown = undefined;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = undefined;
    }
  }

  if (!response.ok) {
    const envelope = (parsed as { error?: Record<string, unknown> } | undefined)?.error;
    const code = typeof envelope?.code === 'string' ? envelope.code : undefined;
    const message = typeof envelope?.message === 'string' ? envelope.message : undefined;
    throw new ApiError(
      response.status,
      code ?? `HTTP_${response.status}`,
      message ?? `Requête ${path} en échec (${response.status}).`,
      envelope ?? {}
    );
  }

  // A 2xx without a `data` envelope is not a valid response from this API — most
  // often it is the SPA's own index.html served back by a misrouted /api path.
  // Returning `undefined` typed as T would push the failure into the caller as a
  // TypeError on a blank page, so surface it here instead.
  const envelope = parsed as { data?: T; truncated?: boolean; nextToken?: string } | undefined;
  if (!envelope || envelope.data === undefined) {
    throw new ApiError(
      response.status,
      'MALFORMED_RESPONSE',
      `Réponse inattendue de ${path} : enveloppe "data" absente.`
    );
  }

  return { data: envelope.data, truncated: envelope.truncated, nextToken: envelope.nextToken };
}

/**
 * The single entry point for every operator API call. Returns the unwrapped
 * `data` payload for the common case where the envelope flags are not needed.
 */
export async function operatorFetch<T = unknown>(path: string, init?: RequestInit): Promise<T> {
  const env = await operatorRequest<T>(path, init);
  return env.data;
}

/**
 * Variant of {@link operatorFetch} that returns both `data` and top-level envelope flags like `truncated`.
 */
export async function operatorFetchEnvelope<T = unknown>(
  path: string,
  init?: RequestInit
): Promise<{ data: T; truncated?: boolean; nextToken?: string }> {
  return operatorRequest<T>(path, init);
}

