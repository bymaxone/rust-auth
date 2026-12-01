import { createHmac } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CLIENT_REFRESH_ROUTE,
  LOGOUT_ROUTE,
  SILENT_REFRESH_ROUTE,
} from "../src/nextjs/edge-routes";
import { isTokenExpired, verifyJwtToken } from "../src/nextjs/jwt";
import { AuthClientError } from "../src/shared/auth-client-error";
import {
  AUTH_ACCESS_COOKIE_NAME,
  AUTH_HAS_SESSION_COOKIE_NAME,
  AUTH_REFRESH_COOKIE_NAME,
  MFA_TEMP_COOKIE_NAME,
} from "../src/shared/cookie-defaults";

/**
 * Values the edge shares with something it does not control: the route paths a deployment
 * mounts and the browser requests, the cookie names the Rust backend sets, the instant a token
 * stops being valid, and the empty secret no token may verify against.
 */

afterEach(() => {
  vi.useRealTimers();
});

describe("edge routes", () => {
  // The paths the handlers mount on and the proxy and client send to.
  it("names the same-origin auth routes", () => {
    expect([SILENT_REFRESH_ROUTE, CLIENT_REFRESH_ROUTE, LOGOUT_ROUTE]).toEqual([
      "/api/auth/silent-refresh",
      "/api/auth/client-refresh",
      "/api/auth/logout",
    ]);
  });
});

describe("cookie names", () => {
  // The names the Rust backend sets, which the edge reads and clears.
  it("names the session and MFA cookies", () => {
    expect([
      AUTH_ACCESS_COOKIE_NAME,
      AUTH_REFRESH_COOKIE_NAME,
      AUTH_HAS_SESSION_COOKIE_NAME,
      MFA_TEMP_COOKIE_NAME,
    ]).toEqual(["access_token", "refresh_token", "has_session", "mfa_temp_token"]);
  });
});

describe("isTokenExpired", () => {
  // A token is expired from the second its `exp` names, not one second after.
  it.each([
    [-1, true],
    [0, true],
    [1, false],
  ])("treats exp = now %+i as expired: %s", (offset, expired) => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-06-01T12:00:00Z"));
    const now = Math.floor(Date.now() / 1000);

    expect(
      isTokenExpired({
        isValid: true,
        signatureVerified: true,
        payload: { exp: now + offset } as never,
      }),
    ).toBe(expired);
  });
});

describe("verifyJwtToken — an empty secret", () => {
  // A token signed with an empty key does not verify against an empty secret.
  it("refuses a token HMAC'd with the empty key", async () => {
    const now = Math.floor(Date.now() / 1000);
    const encode = (value: object): string =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
      sub: "u_1",
      jti: "j",
      role: "super_admin",
      type: "platform",
      mfaEnabled: false,
      mfaVerified: false,
      iat: now - 10,
      exp: now + 3600,
    })}`;
    const token = `${input}.${createHmac("sha256", "").update(input).digest("base64url")}`;

    await expect(verifyJwtToken(token, "")).resolves.toEqual({
      isValid: false,
      signatureVerified: false,
    });
  });
});

describe("AuthClientError", () => {
  // A subclass keeps its whole prototype chain.
  it("is an instance of a subclass, itself and Error", () => {
    class Throttled extends AuthClientError {}
    const error = new Throttled("slow down", 429);

    expect(error).toBeInstanceOf(Throttled);
    expect(error).toBeInstanceOf(AuthClientError);
    expect(error).toBeInstanceOf(Error);
  });
});
