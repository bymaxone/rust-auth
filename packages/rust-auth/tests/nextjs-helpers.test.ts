import { createHmac } from "node:crypto";

import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  decodeJwtToken,
  getTenantId,
  getUserId,
  getUserRole,
  isTokenExpired,
} from "../src/nextjs/jwt";
import type { DecodedToken } from "../src/nextjs/jwt";
import {
  buildSilentRefreshUrl,
  dedupeSetCookieHeaders,
  getSetCookieHeaders,
  parseSetCookieHeader,
  resolveSafeDestination,
} from "../src/nextjs/proxy";

/**
 * The edge-safe helpers on their own: claim accessors on tokens that lack a claim, the
 * `Set-Cookie` readers and parser, the silent-refresh URL, and the fail-closed answers.
 */

/** The result every failed decode or verification produces. */
const REJECTED: DecodedToken = { isValid: false, signatureVerified: false };

/** A decoded MFA-temp token: it carries neither a role nor a tenant. */
const MFA_TEMP: DecodedToken = {
  isValid: true,
  signatureVerified: false,
  payload: {
    sub: "u_1",
    jti: "j_1",
    type: "mfa_challenge",
    context: "platform",
    iat: 1,
    exp: 2,
  },
};

const SECRET = "an-edge-test-hs256-secret-key-0123456789";

/** A signed access token a working codec both decodes and verifies. */
function signedToken(): string {
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
    sub: "u_1",
    jti: "j_1",
    tenantId: "t_1",
    role: "MEMBER",
    type: "dashboard",
    status: "ACTIVE",
    mfaEnabled: false,
    mfaVerified: false,
    iat: now - 10,
    exp: now + 3600,
  })}`;
  return `${input}.${createHmac("sha256", SECRET).update(input).digest("base64url")}`;
}

/** A headers object on a runtime that has no `Headers.getSetCookie`. */
function headersWithoutGetter(init?: Record<string, string>): Headers {
  const headers = new Headers(init);
  Object.defineProperty(headers, "getSetCookie", { value: undefined });
  return headers;
}

afterEach(() => {
  vi.doUnmock("../tests/wasm-node-glue");
  vi.resetModules();
});

describe("claim accessors on a token without the claim", () => {
  // A token that did not decode must read as expired, anonymous and unscoped.
  it("answers closed for a token with no payload", () => {
    expect(isTokenExpired(REJECTED)).toBe(true);
    expect(getUserId(REJECTED)).toBe("");
    expect(getUserRole(REJECTED)).toBe("");
    expect(getTenantId(REJECTED)).toBeUndefined();
  });

  // An MFA-temp token must never appear to carry a role or a tenant.
  it("gives an MFA-temp token no role and no tenant", () => {
    expect(getUserRole(MFA_TEMP)).toBe("");
    expect(getTenantId(MFA_TEMP)).toBeUndefined();
  });
});

describe("decodeJwtToken — malformed input", () => {
  // A string that is not a compact JWS is refused, not thrown.
  it("rejects a string that is not three segments", async () => {
    await expect(decodeJwtToken("not-a-token")).resolves.toEqual(REJECTED);
  });
});

describe("edge codec that cannot be loaded", () => {
  // Both entry points promise never to throw, including when the wasm module itself fails.
  it("rejects on both decode and verify instead of throwing", async () => {
    vi.resetModules();
    vi.doMock("../tests/wasm-node-glue", () => {
      throw new Error("wasm unavailable");
    });
    const jwt = await import("../src/nextjs/jwt");

    await expect(jwt.decodeJwtToken(signedToken())).resolves.toEqual(REJECTED);
    await expect(jwt.verifyJwtToken(signedToken(), SECRET)).resolves.toEqual(REJECTED);
  });
});

describe("getSetCookieHeaders without Headers.getSetCookie", () => {
  // The combined header is the only source on such a runtime.
  it("returns the combined header as the single entry", () => {
    expect(getSetCookieHeaders(headersWithoutGetter({ "set-cookie": "a=1; Path=/" }))).toEqual([
      "a=1; Path=/",
    ]);
  });

  // No cookie header means no entries, not an empty string entry.
  it("returns an empty list when there is no cookie header", () => {
    expect(getSetCookieHeaders(headersWithoutGetter())).toEqual([]);
  });
});

describe("parseSetCookieHeader", () => {
  // Every recognised attribute is read, whatever its casing; unknown ones are ignored.
  it("reads each attribute and ignores an unknown one", () => {
    const parsed = parseSetCookieHeader(
      "sid=v; PATH=/auth; Domain=example.com; Max-Age=60; Expires=Thu, 01 Jan 2026 00:00:00 GMT; " +
        "Secure; HttpOnly; SameSite=Lax; Partitioned",
    );

    expect(parsed).toEqual({
      name: "sid",
      value: "v",
      path: "/auth",
      domain: "example.com",
      maxAge: 60,
      expires: "Thu, 01 Jan 2026 00:00:00 GMT",
      secure: true,
      httpOnly: true,
      sameSite: "Lax",
    });
  });

  // Headers with no usable name yield an empty name rather than a partial cookie.
  it.each(["", "  ;  ", "novalue", "=orphan"])("yields an empty name for %j", (raw) => {
    expect(parseSetCookieHeader(raw)).toEqual({ name: "" });
  });
});

describe("dedupeSetCookieHeaders — malformed entries", () => {
  // Nameless headers are keyed by their whole text, so distinct ones are not collapsed.
  it("keeps distinct nameless headers and collapses identical ones", () => {
    expect(dedupeSetCookieHeaders(["junk", "other", "junk"])).toEqual(["junk", "other"]);
  });
});

describe("buildSilentRefreshUrl", () => {
  const request = new NextRequest("https://app.test/reports?page=2");

  // By default the user returns to the exact path and query being requested.
  it("returns to the current path and query by default", () => {
    const url = buildSilentRefreshUrl(request);

    expect(url.origin).toBe("https://app.test");
    expect(url.pathname).toBe("/api/auth/silent-refresh");
    expect(url.searchParams.get("redirectTo")).toBe("/reports?page=2");
  });

  // An explicit destination replaces the current location.
  it("carries an explicit destination", () => {
    expect(buildSilentRefreshUrl(request, "/home").searchParams.get("redirectTo")).toBe("/home");
  });
});

describe("resolveSafeDestination — parser-level escapes", () => {
  // The URL parser strips tabs, which turns this path into another authority.
  it("refuses a path that parses to another origin", () => {
    expect(resolveSafeDestination("/\t/evil.example", "https://app.test", "/login")).toBe("/login");
  });

  // A value the URL parser rejects outright falls back instead of throwing.
  it("falls back when the destination cannot be parsed", () => {
    expect(resolveSafeDestination("/\t/[", "https://app.test", "/login")).toBe("/login");
  });
});
