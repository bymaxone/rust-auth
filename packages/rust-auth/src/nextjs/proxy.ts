/**
 * @fileoverview The edge middleware proxy and its edge-safe request/cookie helpers. The proxy
 * verifies the access token with the WASM verifier and applies the nest-auth security
 * patterns: background-request detection, a redirect-loop counter, an `expired` redirect
 * reason, the `has_session` silent-refresh signal, status blocking, RBAC, and UI-only
 * `x-user-*` propagation headers. A token is never placed in a URL.
 * @layer nextjs-server
 */

// Imported with the explicit `.js` extension: when this package is installed by a Next 16
// consumer and externalized (`serverExternalPackages`), the built `dist/nextjs` is loaded by
// Node's native ESM resolver, which cannot resolve the bare subpath `next/server` because
// `next` ships no `exports` map (extensionless subpaths require a fully-specified path). The
// `.js` specifier resolves identically under bundlers and Vitest.
import { NextResponse } from "next/server.js";
import type { NextRequest } from "next/server.js";

import {
  AUTH_ACCESS_COOKIE_NAME,
  AUTH_HAS_SESSION_COOKIE_NAME,
  AUTH_HAS_SESSION_COOKIE_VALUE,
} from "../shared/cookie-defaults";
import { AUTH_ROUTE_PREFIX } from "../shared/routes";
import { SILENT_REFRESH_ROUTE } from "./edge-routes";
import {
  getTenantId,
  getUserId,
  getUserRole,
  isTokenExpired,
  verifyJwtToken,
} from "./jwt";
import type { DecodedToken } from "./jwt";

/**
 * The access-token `type` discriminants the proxy will admit — the dashboard and platform
 * access tokens. Any other type, notably the short-lived MFA-temp `mfa_challenge`, must never
 * gate a protected route, so it is treated as unauthenticated.
 */
const ACCESS_TOKEN_TYPES: readonly string[] = ["dashboard", "platform"];

/** The query parameter that counts redirect bounces, used to break refresh loops. */
const REDIRECT_COUNT_PARAM = "_r";

/** The default sign-in path unauthenticated users are redirected to. */
const DEFAULT_LOGIN_PATH = "/login";

/** The default ceiling on redirect bounces before the proxy stops trying to recover. */
const DEFAULT_MAX_REDIRECTS = 3;

/**
 * The `Cache-Control` value on every refusal the proxy emits for a background request. It
 * stops a CDN or the client router cache from storing the 401 and replaying it to a later,
 * genuinely authenticated visitor.
 */
export const NO_STORE_CACHE_CONTROL = "no-store, no-cache";

/** A single RBAC rule: the roles permitted under a path prefix. */
export interface AuthProxyRoleRule {
  /** The path prefix this rule guards (e.g. `/admin`). */
  pathPrefix: string;
  /** The roles allowed to access matched paths. */
  roles: readonly string[];
}

/** Configuration for {@link createAuthProxy}. Every field is optional. */
export interface AuthProxyConfig {
  /** Where to send unauthenticated users. Defaults to `/login`. */
  loginPath?: string;
  /**
   * The HS256 secret for authoritative token verification. Without a non-empty secret the
   * proxy fails closed: every request is treated as unauthenticated, since it can never
   * verify a token's signature and must not admit one it cannot prove genuine.
   */
  accessTokenSecret?: string | null;

  /**
   * The `iss` the backend stamps on its tokens, when `jwt.issuer` is configured there.
   *
   * The backend refuses any token that does not carry it. Leaving this unset here means the
   * proxy accepts one minted for a different issuer that trusts the same secret — with HS256
   * the verifier can also sign, so that is a real party, not a hypothetical one.
   */
  expectedIssuer?: string | null;

  /** The `aud` the backend stamps, when `jwt.audience` is configured. See {@link expectedIssuer}. */
  expectedAudience?: string | null;
  /** Path prefixes that bypass auth entirely (e.g. `/_next`, `/public`). */
  publicPaths?: readonly string[];
  /** RBAC rules applied to the first matching `pathPrefix`. */
  roleRules?: readonly AuthProxyRoleRule[];
  /** Account statuses denied access to protected routes (e.g. `SUSPENDED`, `BANNED`). */
  blockedStatuses?: readonly string[];
  /** The same-origin route used to attempt a silent refresh. Defaults to the silent-refresh route. */
  silentRefreshPath?: string;
  /** The redirect-bounce ceiling before giving up. Defaults to `3`. */
  maxRedirects?: number;
  /** The backend mount prefix (reserved for prefix-aware extensions). Defaults to `'auth'`. */
  routePrefix?: string;
}

/** The fully-resolved proxy configuration, with every default applied. */
export interface ResolvedAuthProxyConfig {
  /** The resolved sign-in path. */
  loginPath: string;
  /** The resolved HS256 secret, or `null` to fail closed (no request is authenticated). */
  accessTokenSecret: string | null;
  expectedIssuer: string | null;
  expectedAudience: string | null;
  /** The resolved public path-prefix list. */
  publicPaths: readonly string[];
  /** The resolved RBAC rules. */
  roleRules: readonly AuthProxyRoleRule[];
  /** The resolved blocked-status list. */
  blockedStatuses: readonly string[];
  /** The resolved silent-refresh route. */
  silentRefreshPath: string;
  /** The resolved redirect-bounce ceiling. */
  maxRedirects: number;
  /** The resolved backend mount prefix. */
  routePrefix: string;
}

/**
 * A proxy instance. The object is destructurable as `const { proxy } = createAuthProxy(...)`,
 * so it can be re-exported directly as a Next middleware `export const middleware = proxy`.
 */
export interface AuthProxyInstance {
  /** The middleware function: verify the request and return a `next`/redirect response. */
  readonly proxy: (request: NextRequest) => Promise<NextResponse>;
  /** The fully-resolved configuration driving this instance. */
  readonly config: ResolvedAuthProxyConfig;
}

/** Apply every default to a partial {@link AuthProxyConfig}. */
function resolveConfig(config: AuthProxyConfig): ResolvedAuthProxyConfig {
  return {
    loginPath: config.loginPath ?? DEFAULT_LOGIN_PATH,
    accessTokenSecret: config.accessTokenSecret ?? null,
    expectedIssuer: config.expectedIssuer ?? null,
    expectedAudience: config.expectedAudience ?? null,
    publicPaths: config.publicPaths ?? [],
    roleRules: config.roleRules ?? [],
    blockedStatuses: config.blockedStatuses ?? [],
    silentRefreshPath: config.silentRefreshPath ?? SILENT_REFRESH_ROUTE,
    maxRedirects: config.maxRedirects ?? DEFAULT_MAX_REDIRECTS,
    routePrefix: config.routePrefix ?? AUTH_ROUTE_PREFIX,
  };
}

/**
 * Build an edge middleware proxy that gates protected routes on a verified access token.
 *
 * @param config - The proxy configuration; see {@link AuthProxyConfig}.
 * @returns An {@link AuthProxyInstance} exposing `proxy` and the resolved `config`.
 */
export function createAuthProxy(config: AuthProxyConfig): AuthProxyInstance {
  const resolved = resolveConfig(config);

  const proxy = async (request: NextRequest): Promise<NextResponse> => {
    const { pathname } = request.nextUrl;
    if (isPublicPath(pathname, resolved.publicPaths)) {
      // A public path still has to have the caller's `x-user-*` stripped: they are forgeable
      // by anyone and the page behind a public route renders with whatever it is handed. This
      // arm used to forward them verbatim, so the headers were spoofable with no token at all.
      const headers = new Headers(request.headers);
      stripUserHeaders(headers);
      return NextResponse.next({ request: { headers } });
    }

    const token = request.cookies.get(AUTH_ACCESS_COOKIE_NAME)?.value;
    const secret = resolved.accessTokenSecret;
    // Fail closed: a request is authenticated only by an authoritative HS256 verification
    // with a non-empty secret. Without a secret the decode-only path would admit any
    // structurally valid (even forged) token, so a missing secret is unauthenticated.
    if (token === undefined || secret === null || secret.length === 0) {
      return handleUnauthenticated(request, resolved);
    }
    const decoded: DecodedToken = await verifyJwtToken(token, secret, {
      issuer: resolved.expectedIssuer,
      audience: resolved.expectedAudience,
    });

    // Reject an unverified, expired, or non-access token. `signatureVerified` rather than
    // `isValid`: the latter is `true` for any structurally decodable, unexpired token, which is
    // exactly what `decodeJwtToken` produces without checking a signature at all. Reading it
    // here would therefore admit a forged token to anyone who could route one through a
    // decode. `verifyJwtToken` itself now fails closed on a missing secret, so this is the
    // second lock on the same door — and the one that survives a refactor of the first. Admitting a non-access type —
    // notably the MFA-temp `mfa_challenge` issued before the second factor clears — would let
    // a half-authenticated session reach a protected route, so only an access token is admitted.
    if (!decoded.signatureVerified || isTokenExpired(decoded) || !isAccessToken(decoded)) {
      return handleUnauthenticated(request, resolved);
    }

    const payload = decoded.payload;
    const status = payload && "status" in payload ? payload.status : undefined;
    if (status !== undefined && resolved.blockedStatuses.includes(status)) {
      return redirectToLogin(request, resolved.loginPath, "blocked");
    }

    const role = getUserRole(decoded);
    const rule = resolved.roleRules.find((candidate) => pathname.startsWith(candidate.pathPrefix));
    if (rule && !rule.roles.includes(role)) {
      return redirectToLogin(request, resolved.loginPath, "forbidden");
    }

    return forwardWithUserHeaders(request, {
      id: getUserId(decoded),
      role,
      tenantId: getTenantId(decoded),
      status,
    });
  };

  return { proxy, config: resolved };
}

/** Handle a missing/invalid token: try a silent refresh when possible, else redirect to login. */
function handleUnauthenticated(
  request: NextRequest,
  config: ResolvedAuthProxyConfig,
): NextResponse {
  // A background (RSC/prefetch/state-tree) request must never be redirected — that would
  // poison the router cache with a login document. It must never be let through either: the
  // headers that mark a request as background are client-forgeable, so `NextResponse.next()`
  // here would let anyone bypass this gate by sending `RSC: 1` and have the protected page's
  // server components render for an unauthenticated caller. Refuse with a bare 401 instead;
  // the client router falls back to a full navigation, where a redirect is appropriate.
  if (isBackgroundRequest(request)) {
    return backgroundUnauthorized();
  }

  const bounces = redirectCount(request);
  const hasSession =
    request.cookies.get(AUTH_HAS_SESSION_COOKIE_NAME)?.value === AUTH_HAS_SESSION_COOKIE_VALUE;

  // A live `has_session` signal plus headroom under the bounce ceiling means a silent refresh
  // is worth attempting before falling back to the sign-in redirect.
  if (hasSession && bounces < config.maxRedirects) {
    return redirectToPath(request, config.silentRefreshPath, {
      redirectTo: request.nextUrl.pathname + request.nextUrl.search,
      [REDIRECT_COUNT_PARAM]: String(bounces + 1),
    });
  }

  return redirectToLogin(request, config.loginPath, "expired");
}

/**
 * Whether `path` holds a control character (U+0000 to U+001F, or U+007F). None may reach a header
 * value: a raw CR or LF splits the response.
 */
function holdsControlCharacter(path: string): boolean {
  return Array.from(path).some((char) => char < " " || char === "\u007f");
}

/**
 * Reduce `path` to something that can only ever name a location on this origin.
 *
 * Not naming an origin is necessary and not sufficient. `//attacker.example` carries no
 * scheme, satisfies `startsWith('/')`, and is read by every browser as an authority — as is
 * its backslash spelling, which browsers normalise to the same thing. Resolving it against the
 * placeholder base and taking `pathname` does keep the redirect same-origin, but it does so by
 * silently substituting a different destination for the caller's: `//attacker.example/login`
 * becomes `/login`, and nothing anywhere reports that the input was rejected.
 *
 * A refused path falls back to `/` rather than throwing. This runs in middleware, where a throw
 * is a 500 on a request that was otherwise fine.
 *
 * @param path - The intended same-origin path.
 * @returns `path` when it can only name this origin, `/` otherwise.
 */
export function toSameOriginPath(path: string): string {
  if (!path.startsWith("/")) return "/";
  if (path.startsWith("//") || path.startsWith("/\\")) return "/";
  if (holdsControlCharacter(path)) return "/";
  return path;
}

/**
 * Build a redirect to a same-origin `path`.
 *
 * The `Location` must be absolute, and that is not a stylistic choice: Next parses the header
 * this middleware sets by handing it straight to `new NextURL(location, ...)`, with no base to
 * resolve against. A relative `Location` — which RFC 7231 §7.1.2 permits and every browser
 * resolves — throws `ERR_INVALID_URL` there, before the response is ever sent. Every
 * unauthenticated request would 500.
 *
 * Naming `request.nextUrl.origin`, which Next derives from the `Host` header, does not hand a
 * self-hosted deployment answering on any host an open redirect. Next compares the two hosts
 * immediately afterwards and, when they match, rewrites `Location` to a path — and they always
 * match here, because both sides come from this same request. A forged `Host` therefore never
 * reaches the browser: it is stripped, and the browser resolves the path against the URL it
 * actually requested.
 *
 * What that normalisation does NOT cover is a `Location` on a genuinely different origin, which
 * Next leaves absolute and the browser follows. That is the case {@link toSameOriginPath} exists
 * to refuse, and it is why the path is validated here rather than trusted.
 *
 * @param request - The request being answered; its origin is the only one this may name.
 * @param path - A same-origin path beginning with `/`, optionally carrying a query string.
 * @param params - Query parameters to set on it.
 * @returns A 307 response whose `Location` is absolute and on this request's own origin.
 */
function redirectToPath(
  request: NextRequest,
  path: string,
  params: Record<string, string> = {},
): NextResponse {
  const url = new URL(toSameOriginPath(path), request.nextUrl.origin);
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }
  return new NextResponse(null, {
    status: 307,
    // The fragment rides along. It never reaches the server, so nothing here can act on it —
    // but it is where the browser lands, and a deployment using hash routing, or a configured
    // `loginPath` carrying an anchor, would otherwise be redirected somewhere else silently.
    headers: { location: url.toString() },
  });
}

/**
 * The refusal returned to an unauthenticated background request: a bare 401 that is never
 * cached. Returning `NextResponse.next()` here would turn the forgeable `RSC` /
 * `Next-Router-Prefetch` / `Next-Router-State-Tree` headers into an auth bypass.
 */
function backgroundUnauthorized(): NextResponse {
  return new NextResponse(null, {
    status: 401,
    headers: { "Cache-Control": NO_STORE_CACHE_CONTROL },
  });
}

/**
 * The same refusal for a background request that authenticated but is not allowed through —
 * a blocked account, or a role the route does not admit.
 *
 * 403 rather than 401 because the caller's credential is genuine and re-authenticating will
 * not help: a 401 invites the client to refresh a token that is already valid, and for a
 * blocked account that loop never terminates.
 */
function backgroundForbidden(): NextResponse {
  return new NextResponse(null, {
    status: 403,
    headers: { "Cache-Control": NO_STORE_CACHE_CONTROL },
  });
}

/**
 * Build a sign-in redirect carrying a `reason` and a same-origin `redirectTo`; never a token.
 *
 * A background request is refused with a status instead. Both halves of that matter. It must
 * not be let through — the headers marking a request as background are client-forgeable, so
 * `NextResponse.next()` would make a forged `RSC: 1` render the guarded page — and it must not
 * be REDIRECTED either, which is the half this used to get wrong: the client router caches the
 * response against the route it asked for, so answering a prefetch of `/admin` with a redirect
 * to `/login` puts a login document in the cache for `/admin`, and the next genuine navigation
 * there renders it. `handleUnauthenticated` already refused for exactly that reason; a request
 * that authenticated and then failed the status or RBAC gate poisons the same cache the same
 * way.
 */
function redirectToLogin(
  request: NextRequest,
  loginPath: string,
  reason: string,
): NextResponse {
  if (isBackgroundRequest(request)) {
    return backgroundForbidden();
  }
  return redirectToPath(request, loginPath, {
    reason,
    redirectTo: resolveSafeDestination(
      request.nextUrl.pathname + request.nextUrl.search,
      request.nextUrl.origin,
      loginPath,
    ),
  });
}

/**
 * Forward the request with UI-only `x-user-*` headers (advisory; never authoritative).
 *
 * Every one of them is DELETED from the caller's copy first, then set only from the verified
 * token. The `tenantId` and `status` sets are conditional, and a request that reaches here
 * always carries both claims — the proxy refuses a token missing either — so this is
 * defence-in-depth rather than a hole being closed: it removes the asymmetry where two of the
 * four headers were authoritative and two depended on a claim being present, which is not a
 * distinction a consumer reading them could see. The public-path arm below is the case that
 * WAS reachable: it forwarded the caller's headers verbatim, with no token involved at all.
 */
function stripUserHeaders(headers: Headers): void {
  headers.delete("x-user-id");
  headers.delete("x-user-role");
  headers.delete("x-user-tenant-id");
  headers.delete("x-user-status");
}

function forwardWithUserHeaders(
  request: NextRequest,
  user: { id: string; role: string; tenantId: string | undefined; status: string | undefined },
): NextResponse {
  const headers = new Headers(request.headers);
  stripUserHeaders(headers);
  headers.set("x-user-id", user.id);
  headers.set("x-user-role", user.role);
  if (user.tenantId !== undefined) headers.set("x-user-tenant-id", user.tenantId);
  if (user.status !== undefined) headers.set("x-user-status", user.status);
  return NextResponse.next({ request: { headers } });
}

/** Whether a pathname is matched by any configured public prefix. */
function isPublicPath(pathname: string, publicPaths: readonly string[]): boolean {
  // The prefix must end at a segment boundary. A bare `startsWith` made `/login` exempt
  // `/loginhistory` too, and the direction of that mistake is fail-open: a route the operator
  // meant to protect becomes public because its name happens to start with a public one.
  return publicPaths.some(
    (prefix) => pathname === prefix || pathname.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`),
  );
}

/**
 * Whether a verified token is an access token. A token with no `type`, or a non-access type
 * such as the MFA-temp `mfa_challenge`, is rejected so only a genuine access token can
 * authenticate a protected route.
 *
 * @param token - A verified {@link DecodedToken}.
 * @returns `true` only for the dashboard / platform access discriminants.
 */
function isAccessToken(token: DecodedToken): boolean {
  const payload = token.payload;
  if (payload === undefined || !("type" in payload)) return false;
  return ACCESS_TOKEN_TYPES.includes(payload.type);
}

/** Read the redirect-bounce counter from the `_r` query parameter. */
function redirectCount(request: NextRequest): number {
  const raw = request.nextUrl.searchParams.get(REDIRECT_COUNT_PARAM);
  const parsed = raw === null ? 0 : Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? Math.max(parsed, 0) : 0;
}

/** A parsed `Set-Cookie` header. {@link parseSetCookieHeader} never returns `null`. */
export interface ParsedSetCookie {
  /** The cookie name, or `''` for a malformed header. */
  name: string;
  /** The cookie value, when present. */
  value?: string;
  /** The `Path` attribute, when present. */
  path?: string;
  /** The `Domain` attribute, when present. */
  domain?: string;
  /** The `Max-Age` attribute as a number, when present. */
  maxAge?: number;
  /** The `Expires` attribute, when present. */
  expires?: string;
  /** Whether the `Secure` attribute is set. */
  secure?: boolean;
  /** Whether the `HttpOnly` attribute is set. */
  httpOnly?: boolean;
  /** The `SameSite` attribute, when present. */
  sameSite?: string;
}

/**
 * Read every `Set-Cookie` value from a `Headers` instance. Uses the standard
 * `Headers.getSetCookie()` when available (edge/undici), falling back to the single combined
 * header otherwise.
 *
 * @param headers - The response headers to read.
 * @returns The list of raw `Set-Cookie` header values (possibly empty).
 */
export function getSetCookieHeaders(headers: Headers): string[] {
  const withGetter = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof withGetter.getSetCookie === "function") {
    return withGetter.getSetCookie();
  }
  const combined = headers.get("set-cookie");
  return combined ? [combined] : [];
}

/**
 * Collapse duplicate `Set-Cookie` headers by cookie name, keeping the last value seen (so a
 * later rotation wins) while preserving first-seen order.
 *
 * @param cookies - Raw `Set-Cookie` header values.
 * @returns The deduplicated list.
 */
export function dedupeSetCookieHeaders(cookies: readonly string[]): string[] {
  const byName = new Map<string, string>();
  for (const raw of cookies) {
    const { name } = parseSetCookieHeader(raw);
    byName.set(name === "" ? raw : name, raw);
  }
  return [...byName.values()];
}

/**
 * Split a `key=value` cookie attribute into its key and (possibly empty) value. The attribute
 * arrives trimmed; only the whitespace around its `=` is left to remove.
 */
function splitAttribute(attribute: string): [string, string] {
  const index = attribute.indexOf("=");
  if (index === -1) return [attribute, ""];
  return [attribute.slice(0, index).trim(), attribute.slice(index + 1).trim()];
}

/**
 * Parse a raw `Set-Cookie` header. Never returns `null`: a header with no `name=value` pair
 * yields `{ name: '' }`, so callers can branch on an empty name instead of a null check.
 *
 * @param raw - The raw `Set-Cookie` header value.
 * @returns The parsed cookie; `{ name: '' }` when malformed.
 */
export function parseSetCookieHeader(raw: string): ParsedSetCookie {
  const segments = raw.split(";").map((part) => part.trim()).filter((part) => part !== "");
  const [pair, ...attributes] = segments;
  if (pair === undefined) return { name: "" };
  const eq = pair.indexOf("=");
  if (eq <= 0) return { name: "" };
  const name = pair.slice(0, eq).trim();

  const parsed: ParsedSetCookie = { name, value: pair.slice(eq + 1).trim() };
  for (const attribute of attributes) {
    const [key, value] = splitAttribute(attribute);
    switch (key.toLowerCase()) {
      case "path":
        parsed.path = value;
        break;
      case "domain":
        parsed.domain = value;
        break;
      case "max-age":
        parsed.maxAge = Number(value);
        break;
      case "expires":
        parsed.expires = value;
        break;
      case "secure":
        parsed.secure = true;
        break;
      case "httponly":
        parsed.httpOnly = true;
        break;
      case "samesite":
        parsed.sameSite = value;
        break;
    }
  }
  return parsed;
}

/**
 * Whether a request is a framework background fetch (an RSC payload, a router state-tree
 * fetch, or a prefetch) that must not be redirected, since redirecting it would corrupt the
 * client router cache.
 *
 * Every signal read here is a plain request header and therefore client-forgeable, so a
 * `true` result is only ever a hint about response SHAPE (401 instead of a redirect) — never
 * a reason to admit a request. Callers must still refuse an unauthenticated caller.
 *
 * @param request - The incoming request.
 * @returns `true` for RSC/state-tree/prefetch background requests.
 */
export function isBackgroundRequest(request: NextRequest): boolean {
  const headers = request.headers;
  if (headers.get("RSC") === "1") return true;
  if (headers.get("Next-Router-Prefetch") === "1") return true;
  // The router state-tree header carries a serialised tree, not a flag, so any non-empty
  // value marks the request as a partial-render fetch.
  const stateTree = headers.get("Next-Router-State-Tree");
  if (stateTree !== null && stateTree.length > 0) return true;
  const purpose = headers.get("Purpose") ?? headers.get("X-Purpose") ?? headers.get("X-Moz");
  if (purpose === "prefetch") return true;
  const secPurpose = headers.get("Sec-Purpose");
  return secPurpose !== null && secPurpose.includes("prefetch");
}

/**
 * Build the same-origin silent-refresh URL for a request, carrying the destination to return
 * to. The destination is never a token, only a path.
 *
 * @param request - The incoming request.
 * @param redirectTo - An explicit destination; defaults to the current path + query.
 * @returns The silent-refresh URL.
 */
export function buildSilentRefreshUrl(request: NextRequest, redirectTo?: string): URL {
  const url = new URL(SILENT_REFRESH_ROUTE, request.nextUrl.origin);
  url.searchParams.set(
    "redirectTo",
    redirectTo ?? request.nextUrl.pathname + request.nextUrl.search,
  );
  return url;
}

/**
 * Resolve a post-auth destination to a safe, same-origin path — the open-redirect guard.
 * Absolute URLs, protocol-relative (`//host`), backslash-tricked (`/\\host`), and any target
 * that resolves off-origin are rejected in favor of the `loginPath` fallback.
 *
 * The RETURN value is checked as well as the input, and the two are not the same check. The
 * input test rejects a literal `//host`; WHATWG dot-segment normalisation then *produces* one
 * from an input that passed it. `new URL("/..//evil.example", origin)` has a `pathname` of
 * `//evil.example`, and its `origin` is still ours, so the off-origin test passes too — the
 * authority is smuggled out inside the path. It only becomes a redirect off-site when a caller
 * resolves the value again: `new URL("//evil.example", origin)` is `https://evil.example/`.
 * That is not hypothetical — `createSilentRefreshHandler` does exactly that resolution.
 *
 * Re-running the same reduction on the output closes it wherever the value is consumed, which
 * is the property callers are entitled to assume from the name.
 *
 * @param raw - The requested destination (e.g. a `redirectTo` query value).
 * @param origin - The current request origin to compare against.
 * @param loginPath - The fallback returned when `raw` is unsafe or absent.
 * @returns A same-origin `path?query#hash`, or `loginPath`.
 */
export function resolveSafeDestination(
  raw: string | null | undefined,
  origin: string,
  loginPath: string,
): string {
  if (raw === null || raw === undefined) return loginPath;
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return loginPath;
  try {
    const candidate = new URL(raw, origin);
    if (candidate.origin !== origin) return loginPath;
    const resolved = candidate.pathname + candidate.search + candidate.hash;
    return toSameOriginPath(resolved) === resolved ? resolved : loginPath;
  } catch {
    return loginPath;
  }
}
