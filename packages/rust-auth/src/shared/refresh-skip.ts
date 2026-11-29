// Hand-written runtime — NOT ts-rs generated. Derives the refresh-skip suffix list from
// the generated route constants so it can never drift from the server's route table.

import { AUTH_ROUTE_PREFIX, AUTH_ROUTES } from "./routes";
import { trimSlashes } from "./trim-slashes";

/**
 * The routes that must NOT trigger a silent 401 → refresh → retry in the auth
 * fetch wrapper: the credential-entry, token-lifecycle, and public (pre-authentication)
 * endpoints. Refreshing on a 401 from any of these is either pointless (the caller is not
 * yet authenticated) or a refresh loop (the request IS the login/refresh/logout), so they
 * are skipped. Derived from the generated {@link AUTH_ROUTES}, never hand-listed paths.
 */
const SKIP_ROUTES: readonly string[] = [
  AUTH_ROUTES.LOGIN,
  AUTH_ROUTES.REGISTER,
  AUTH_ROUTES.REFRESH,
  AUTH_ROUTES.LOGOUT,
  AUTH_ROUTES.VERIFY_EMAIL,
  AUTH_ROUTES.RESEND_VERIFICATION,
  AUTH_ROUTES.MFA_CHALLENGE,
  AUTH_ROUTES.PASSWORD_FORGOT,
  AUTH_ROUTES.PASSWORD_RESET,
  AUTH_ROUTES.PASSWORD_VERIFY_OTP,
  AUTH_ROUTES.PASSWORD_RESEND_OTP,
  AUTH_ROUTES.PLATFORM_LOGIN,
  AUTH_ROUTES.PLATFORM_MFA_CHALLENGE,
  AUTH_ROUTES.PLATFORM_REFRESH,
  AUTH_ROUTES.PLATFORM_LOGOUT,
  AUTH_ROUTES.INVITATIONS_ACCEPT,
];

/**
 * Build the list of path suffixes a request URL is matched against (by `endsWith`) to
 * decide whether the auth fetch wrapper should skip its single-flight 401 refresh.
 *
 * The generated {@link AUTH_ROUTES} are expressed under the default
 * {@link AUTH_ROUTE_PREFIX}; pass a custom `routePrefix` to rebase the suffixes when the
 * backend is mounted under a different prefix, so the skip-list tracks the actual mount.
 *
 * @param routePrefix - The server mount prefix (leading/trailing slashes are ignored);
 *   defaults to {@link AUTH_ROUTE_PREFIX} (`'auth'`).
 * @returns The frozen list of route-path suffixes to skip refresh for.
 */
export function buildAuthRefreshSkipSuffixes(
  routePrefix: string = AUTH_ROUTE_PREFIX,
): readonly string[] {
  const fromPrefix = `/${AUTH_ROUTE_PREFIX}`;
  const toPrefix = `/${trimSlashes(routePrefix)}`;
  return Object.freeze(
    SKIP_ROUTES.map((route) => route.replace(fromPrefix, toPrefix)),
  );
}

/**
 * The default refresh-skip suffix list, built for the default {@link AUTH_ROUTE_PREFIX}.
 */
export const AUTH_REFRESH_SKIP_PATH_SUFFIXES: readonly string[] =
  buildAuthRefreshSkipSuffixes();
