/**
 * @fileoverview Framework-agnostic, zero-runtime-dependency auth client for the rust-auth
 * backend. Exposes a `fetch`-compatible wrapper with a single-flight 401 refresh and a
 * small typed client over the eight first-party auth endpoints. The only import beyond the
 * platform `fetch` API is the frozen `./shared` surface, so this module is safe to ship to
 * the browser bundle.
 * @layer client
 */

import { AuthClientError } from "../shared/auth-client-error";
import type { AuthErrorResponse } from "../shared/auth-error.types";
import type { AuthResult, LoginResult } from "../shared/auth-result.types";
import type { AuthUserClient } from "../shared/auth-user.types";
import type { AuthErrorCode } from "../shared/error-codes";
import { buildAuthRefreshSkipSuffixes } from "../shared/refresh-skip";
import { AUTH_ROUTE_PREFIX, AUTH_ROUTES } from "../shared/routes";
import {
  trimLeadingSlashes,
  trimSlashes,
  trimTrailingSlashes,
} from "../shared/trim-slashes";

export { AuthClientError } from "../shared/auth-client-error";
export type { AuthErrorCode } from "../shared/error-codes";
export type { AuthErrorResponse } from "../shared/auth-error.types";

/** The default endpoint the 401-refresh single-flight POSTs to (a same-origin Next route). */
const DEFAULT_REFRESH_ENDPOINT = "/api/auth/client-refresh";

/** The default request timeout, in milliseconds. `0` disables the timeout entirely. */
const DEFAULT_TIMEOUT_MS = 30_000;

/** The default content type, sent with a string body and with a request that has no body. */
const DEFAULT_HEADERS: Readonly<Record<string, string>> = {
  "Content-Type": "application/json",
};

/**
 * A `fetch`-compatible function: it accepts the exact same arguments as the platform
 * `fetch` and resolves to a `Response`, so it can be passed anywhere a `fetch` is expected.
 */
export type AuthFetch = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

/**
 * Configuration for {@link createAuthFetch}. Every field is optional; the defaults match the
 * cookie-based session model the backend ships (credentials included, JSON content type).
 */
export interface AuthFetchConfig {
  /** Prepended to relative request URLs (absolute and protocol-relative URLs pass through). */
  baseUrl?: string;
  /** The endpoint the single-flight 401 refresh POSTs to. Defaults to `/api/auth/client-refresh`. */
  refreshEndpoint?: string;
  /** The `credentials` mode for every request. Defaults to `'include'` (cookie sessions). */
  credentials?: RequestCredentials;
  /**
   * Headers sent with every request; a `Request` input's headers override them, and `init.headers`
   * override both. When omitted, a JSON content type goes with a string body or no body, and any
   * other body names its own.
   */
  defaultHeaders?: Record<string, string>;
  /** Invoked once when a 401 refresh ultimately fails, so the host can route to sign-in. */
  onSessionExpired?: () => void;
  /** Per-request timeout in milliseconds enforced via `AbortController`. `0` disables it. */
  timeout?: number;
  /** The backend mount prefix used to rebase the refresh skip-list. Defaults to `'auth'`. */
  routePrefix?: string;
}

/**
 * Build a single `fetch`-compatible function that transparently handles cookie-session
 * auth: it merges the default headers/credentials, enforces a timeout, and — on a 401 from a
 * protected endpoint — performs ONE shared refresh (concurrent 401s await the same in-flight
 * refresh) and retries the original request exactly once. Requests to the credential-entry
 * and token-lifecycle endpoints never trigger a refresh (loop guard); a failed refresh calls
 * `onSessionExpired` and surfaces the original 401.
 *
 * A `Request` input keeps its method, headers, body and signal (`init.signal` replaces the
 * signal); `credentials` comes from `init` or the config, not from the `Request`. A
 * `ReadableStream` passed as `init.body` can be read only once: its 401 still refreshes the
 * session, and is then returned without a retry.
 *
 * @param config - Optional behavior overrides; see {@link AuthFetchConfig}.
 * @returns A reusable {@link AuthFetch}.
 */
export function createAuthFetch(config: AuthFetchConfig = {}): AuthFetch {
  const baseUrl = config.baseUrl ?? "";
  const refreshEndpoint = config.refreshEndpoint ?? DEFAULT_REFRESH_ENDPOINT;
  const credentials = config.credentials ?? "include";
  const configuredHeaders = config.defaultHeaders;
  const defaultHeaders = configuredHeaders ?? { ...DEFAULT_HEADERS };
  const timeout = config.timeout ?? DEFAULT_TIMEOUT_MS;
  const skipSuffixes = buildAuthRefreshSkipSuffixes(config.routePrefix);
  const onSessionExpired = config.onSessionExpired;

  // Concurrent 401s share one in-flight refresh, so a burst posts to the endpoint at most once.
  const runRefresh = singleFlight(() =>
    performRefresh(refreshEndpoint, baseUrl, credentials, defaultHeaders),
  );

  return async (input, init) => {
    const request = input instanceof Request ? input : undefined;
    const resolvedUrl = resolveUrl(toUrlString(input), baseUrl);
    const mergedInit = mergeInit(
      request,
      init,
      credentials,
      configuredHeaders ?? builtInHeaders(request, init?.body),
    );
    // A Request's body can be read once, so each send takes a clone. An `init.body` replaces it
    // unread, and cloning would then reject a Request whose body is already consumed or locked.
    const target = (): Request | string | undefined =>
      init?.body == null ? request?.clone() : request;
    const send = (): Promise<Response> =>
      fetchWithTimeout(target() ?? resolvedUrl, mergedInit, timeout);

    const response = await send();
    if (
      response.status !== 401 ||
      isRefreshSkipped(resolvedUrl, skipSuffixes)
    ) {
      return response;
    }

    const refreshed = await runRefresh();
    if (!refreshed) {
      onSessionExpired?.();
      return response;
    }
    if (init?.body instanceof ReadableStream) return response;
    // Awaited so the Request stays held: the caller's abort reaches the retry through it.
    return await send();
  };
}

/** Share one in-flight `run`: callers during it get its promise; it re-arms once settled. */
function singleFlight(run: () => Promise<boolean>): () => Promise<boolean> {
  let inFlight: Promise<boolean> | null = null;
  return () => {
    if (inFlight === null) {
      inFlight = run();
      void inFlight.finally(() => {
        inFlight = null;
      });
    }
    return inFlight;
  };
}

/** POST the refresh endpoint once and report whether it succeeded (2xx). Never throws. */
async function performRefresh(
  refreshEndpoint: string,
  baseUrl: string,
  credentials: RequestCredentials,
  defaultHeaders: Record<string, string>,
): Promise<boolean> {
  try {
    const response = await fetch(resolveRefreshUrl(refreshEndpoint, baseUrl), {
      method: "POST",
      credentials,
      headers: new Headers(defaultHeaders),
    });
    return response.ok;
  } catch {
    return false;
  }
}

/**
 * Resolve the refresh endpoint. The default (`/api/auth/client-refresh`) is a same-origin
 * Next route, not a backend path, so an absolute URL or a root-relative same-origin path is
 * used verbatim and must never be rebased onto `baseUrl` (which points at the backend). Only
 * a genuinely-relative path (no leading slash, no scheme) is resolved against `baseUrl`;
 * {@link resolveUrl} already passes an absolute URL through unchanged.
 */
function resolveRefreshUrl(refreshEndpoint: string, baseUrl: string): string {
  return refreshEndpoint.startsWith("/")
    ? refreshEndpoint
    : resolveUrl(refreshEndpoint, baseUrl);
}

/**
 * The headers sent when the config names no `defaultHeaders`: the JSON content type for a string
 * body or no body, and nothing for any other body. `request.body` is `undefined` where the
 * platform does not expose it, which counts as a body.
 */
function builtInHeaders(
  request: Request | undefined,
  body: BodyInit | null | undefined,
): Record<string, string> {
  const takesJson =
    body === undefined || body === null
      ? request === undefined || request.body === null
      : typeof body === "string";
  return takesJson ? { ...DEFAULT_HEADERS } : {};
}

/**
 * Layer the headers (defaults, then the `Request`, then `init`), and set the credentials mode and
 * the signal. The `Request`'s own signal goes into the init because what is sent is a clone, and
 * Node holds a clone's link to that signal only weakly: after a collection an abort is lost.
 */
function mergeInit(
  request: Request | undefined,
  init: RequestInit | undefined,
  credentials: RequestCredentials,
  defaultHeaders: Record<string, string>,
): RequestInit {
  const headers = new Headers(defaultHeaders);
  const override = (value: string, key: string): void => {
    headers.set(key, value);
  };
  request?.headers.forEach(override);
  new Headers(init?.headers).forEach(override);
  return {
    ...init,
    credentials: init?.credentials ?? credentials,
    headers,
    signal: init?.signal === undefined ? request?.signal : init.signal,
  };
}

/** Run a `fetch` bounded by an abort timeout; `timeout <= 0` disables the bound. */
async function fetchWithTimeout(
  target: Request | string,
  init: RequestInit,
  timeout: number,
): Promise<Response> {
  if (timeout <= 0) {
    return fetch(target, init);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, timeout);
  const signal = combineSignals(init.signal, controller.signal);
  try {
    return await fetch(target, { ...init, signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Combine a caller's `AbortSignal` with the timeout controller's signal into a single signal
 * for `fetch`. Prefers the native `AbortSignal.any`; on older Node 18 / some browsers where it
 * is absent, it falls back to a forwarding controller so BOTH the caller's abort and the
 * timeout still abort the request.
 *
 * @param callerSignal - The caller-supplied signal, if any.
 * @param timeoutSignal - The timeout controller's signal (always present).
 * @returns A single signal honoring both sources.
 */
function combineSignals(
  callerSignal: AbortSignal | null | undefined,
  timeoutSignal: AbortSignal,
): AbortSignal {
  if (!callerSignal) return timeoutSignal;
  const anyFn = (
    AbortSignal as { any?: (signals: AbortSignal[]) => AbortSignal }
  ).any;
  if (typeof anyFn === "function") {
    return anyFn([callerSignal, timeoutSignal]);
  }
  // Fallback: forward either source's abort onto one controller, whose signal drives fetch.
  const controller = new AbortController();
  const onAbort = (): void => {
    controller.abort();
  };
  if (callerSignal.aborted || timeoutSignal.aborted) {
    controller.abort();
  } else {
    // A signal dispatches `abort` at most once, so each listener runs at most once.
    callerSignal.addEventListener("abort", onAbort);
    timeoutSignal.addEventListener("abort", onAbort);
  }
  return controller.signal;
}

/** Normalize any `fetch` input to a URL string for matching and base-URL resolution. */
function toUrlString(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

/** Prepend `baseUrl` to a relative URL; absolute and protocol-relative URLs pass through. */
function resolveUrl(url: string, baseUrl: string): string {
  if (
    baseUrl === "" ||
    url.startsWith("//") ||
    /^[a-z][a-z0-9+.-]*:\/\//i.test(url)
  ) {
    return url;
  }
  return `${trimTrailingSlashes(baseUrl)}/${trimLeadingSlashes(url)}`;
}

/** True when the request path ends with a refresh-skip suffix (query/hash ignored). */
function isRefreshSkipped(
  url: string,
  skipSuffixes: readonly string[],
): boolean {
  const end = url.search(/[?#]/);
  const pathPart = end === -1 ? url : url.slice(0, end);
  return skipSuffixes.some((suffix) => pathPart.endsWith(suffix));
}

/**
 * Credentials accepted by {@link AuthClient.login} / {@link AuthClient.register}. The
 * `tenantId` scopes the lookup to a tenant, matching the backend's multi-tenant model.
 *
 * It is OPTIONAL, and which of the two shapes is correct is the deployment's to decide, not
 * this client's. A backend that configures a `TenantIdResolver` derives the tenant from the
 * request and **refuses** a body that names one (`400 auth.validation` on `tenantId`); a
 * backend without one requires it, and refuses a body that names none with the same error.
 * Omitting the field when the caller named nothing is what lets one client serve both — and
 * why nothing here invents a value: a tenant the caller never chose is the divergence the
 * backend's refusal exists to surface.
 */
export interface LoginInput {
  /** The account email. */
  email: string;
  /** The account password (sent over the wire to the backend, never stored). */
  password: string;
  /** The tenant the account belongs to; omit under a resolver-configured backend. */
  tenantId?: string;
}

/** Registration payload for {@link AuthClient.register}. */
export interface RegisterInput {
  /** The new account email. */
  email: string;
  /** The new account password. */
  password: string;
  /** The new account display name. */
  name: string;
  /** The tenant the account is created under; omit under a resolver-configured backend. */
  tenantId?: string;
}

/** The fields shared by every {@link ResetPasswordInput} variant. */
interface ResetPasswordBase {
  /** The account email. */
  email: string;
  /** The tenant the account belongs to; omit under a resolver-configured backend. */
  tenantId?: string;
  /** The new password to set. */
  newPassword: string;
}

/**
 * Password-reset payload: the base fields plus EXACTLY ONE proof of ownership — an emailed
 * reset `token`, a one-time `otp`, or a previously `verifiedToken`. The mutually-exclusive
 * `never` members make supplying two proofs a compile error.
 */
export type ResetPasswordInput =
  | (ResetPasswordBase & { token: string; otp?: never; verifiedToken?: never })
  | (ResetPasswordBase & { otp: string; token?: never; verifiedToken?: never })
  | (ResetPasswordBase & { verifiedToken: string; token?: never; otp?: never });

/**
 * The typed client over the eight first-party auth endpoints. Each method issues one request
 * through the configured {@link AuthFetch}, parses the success shape, and throws an
 * {@link AuthClientError} carrying the `{ error: { code, message } }` envelope on any non-2xx.
 */
export interface AuthClient {
  /** POST `/auth/login`; resolves a full {@link AuthResult} or an MFA challenge. */
  login(input: LoginInput): Promise<LoginResult>;
  /** POST `/auth/register`; resolves the created session as an {@link AuthResult}. */
  register(data: RegisterInput): Promise<AuthResult>;
  /** POST `/auth/logout`; resolves once the server has cleared the session. */
  logout(): Promise<void>;
  /** POST `/auth/refresh`; resolves the rotated session as an {@link AuthResult}. */
  refresh(): Promise<AuthResult>;
  /** GET `/auth/me`; resolves the current authenticated user. */
  getMe(): Promise<AuthUserClient>;
  /** POST `/auth/mfa/challenge` with the MFA temp token and TOTP code. */
  mfaChallenge(tempToken: string, code: string): Promise<AuthResult>;
  /** POST `/auth/password/forgot-password` to start a password reset. */
  forgotPassword(email: string, tenantId?: string): Promise<void>;
  /** POST `/auth/password/reset-password` to complete a password reset. */
  resetPassword(input: ResetPasswordInput): Promise<void>;
}

/**
 * Configuration for {@link createAuthClient}. Extends {@link AuthFetchConfig} (minus
 * `baseUrl`, which becomes required) and lets the caller reuse an existing {@link AuthFetch}.
 */
export interface AuthClientConfig extends Omit<AuthFetchConfig, "baseUrl"> {
  /** The backend origin every endpoint is resolved against (e.g. `https://api.example.com`). */
  baseUrl: string;
  /** The backend mount prefix used to rebase endpoint paths. Defaults to `'auth'`. */
  routePrefix?: string;
  /** An existing fetch wrapper to reuse; one is built from this config when omitted. */
  authFetch?: AuthFetch;
}

/**
 * Build a typed {@link AuthClient}. When `config.authFetch` is supplied it is reused as-is;
 * otherwise a single-flight-refreshing {@link AuthFetch} is built from `config`.
 *
 * @param config - The client configuration; `baseUrl` is required.
 * @returns A typed client over the eight first-party auth endpoints.
 */
export function createAuthClient(config: AuthClientConfig): AuthClient {
  const authFetch = config.authFetch ?? createAuthFetch(config);
  const routePrefix = config.routePrefix ?? AUTH_ROUTE_PREFIX;
  const routes = {
    register: rebaseRoute(AUTH_ROUTES.REGISTER, routePrefix),
    login: rebaseRoute(AUTH_ROUTES.LOGIN, routePrefix),
    logout: rebaseRoute(AUTH_ROUTES.LOGOUT, routePrefix),
    refresh: rebaseRoute(AUTH_ROUTES.REFRESH, routePrefix),
    me: rebaseRoute(AUTH_ROUTES.ME, routePrefix),
    mfaChallenge: rebaseRoute(AUTH_ROUTES.MFA_CHALLENGE, routePrefix),
    forgotPassword: rebaseRoute(AUTH_ROUTES.PASSWORD_FORGOT, routePrefix),
    resetPassword: rebaseRoute(AUTH_ROUTES.PASSWORD_RESET, routePrefix),
  } as const;

  return {
    login: async (input) =>
      readJson<LoginResult>(await authFetch(routes.login, jsonPost(input))),
    register: async (data) =>
      readJson<AuthResult>(await authFetch(routes.register, jsonPost(data))),
    logout: async () => {
      await ensureOk(await authFetch(routes.logout, { method: "POST" }));
    },
    refresh: async () =>
      readJson<AuthResult>(await authFetch(routes.refresh, { method: "POST" })),
    // `GET /auth/me` answers with the bare user object, not a `{ user }` envelope — see
    // `user_body` in the axum adapter. Unwrapping a key the server does not send returned
    // `undefined` while every other signal said "authenticated", so `AuthProvider` reported a
    // session with no user and a consumer reading `user.role` threw on a perfectly good login.
    getMe: async () =>
      readJson<AuthUserClient>(await authFetch(routes.me, { method: "GET" })),
    mfaChallenge: async (tempToken, code) =>
      readJson<AuthResult>(
        await authFetch(
          routes.mfaChallenge,
          jsonPost({ mfaTempToken: tempToken, code }),
        ),
      ),
    forgotPassword: async (email, tenantId) => {
      await ensureOk(
        await authFetch(routes.forgotPassword, jsonPost({ email, tenantId })),
      );
    },
    resetPassword: async (input) => {
      await ensureOk(await authFetch(routes.resetPassword, jsonPost(input)));
    },
  };
}

/** Build a JSON `POST` init from a payload. */
function jsonPost(payload: unknown): RequestInit {
  return { method: "POST", body: JSON.stringify(payload) };
}

/** One of the generated default route paths, all under `/auth/`. */
type AuthRoute = (typeof AUTH_ROUTES)[keyof typeof AUTH_ROUTES];

/** Rebase a default `/auth/...` route path onto a custom mount prefix. */
function rebaseRoute(routePath: AuthRoute, routePrefix: string): string {
  const defaultMount = `/${AUTH_ROUTE_PREFIX}`;
  return `/${trimSlashes(routePrefix)}${routePath.slice(defaultMount.length)}`;
}

/** Throw an {@link AuthClientError} for a non-2xx response; otherwise return it unchanged. */
async function ensureOk(response: Response): Promise<Response> {
  if (response.ok) return response;
  throw await toAuthClientError(response);
}

/** Assert a 2xx response and parse its JSON body as `T`. */
async function readJson<T>(response: Response): Promise<T> {
  await ensureOk(response);
  return (await response.json()) as T;
}

/** Parse the `{ error: { code, message } }` envelope into an {@link AuthClientError}. */
async function toAuthClientError(response: Response): Promise<AuthClientError> {
  let parsed: unknown;
  try {
    parsed = await response.json();
  } catch {
    // A non-JSON or empty error body leaves only the HTTP status as a signal.
  }
  if (!isErrorEnvelope(parsed)) {
    return new AuthClientError(
      response.statusText || "Request failed",
      response.status,
    );
  }
  // The wire `code` is an open string; the shared union is forward-compatible and the
  // thrown error's `.code` is widened to `AuthResponseCode`, so this is a safe narrowing.
  const body: AuthErrorResponse = {
    code: parsed.error.code as AuthErrorCode,
    message: parsed.error.message,
  };
  return new AuthClientError(body.message, response.status, body);
}

/** The backend error envelope: `{ error: { code, message, details? } }`. */
interface AuthErrorEnvelope {
  error: { code: string; message: string; details?: unknown };
}

/** True for a non-null object, whose members can be read without throwing. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/**
 * Type guard for the backend `{ error: { code, message } }` envelope. It runs outside the body
 * parser's `try`, so a guard that let a non-object through would throw rather than be swallowed.
 */
function isErrorEnvelope(value: unknown): value is AuthErrorEnvelope {
  const error = isRecord(value) ? value.error : undefined;
  return (
    isRecord(error) &&
    typeof error.code === "string" &&
    typeof error.message === "string"
  );
}
