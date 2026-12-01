import { createHmac } from "node:crypto";

import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";

import {
  createAuthProxy,
  dedupeSetCookieHeaders,
  isBackgroundRequest,
  parseSetCookieHeader,
  resolveSafeDestination,
  toSameOriginPath,
} from "../src/nextjs/proxy";

/**
 * Edges of the proxy and its exported helpers that a happy-path test does not pin: the resolved
 * defaults, the reason a refused session is sent to sign-in with, how a role rule's prefix is
 * matched, the exact fallbacks of the open-redirect guards, the `Set-Cookie` parser's handling of
 * whitespace and empty segments, and which `Sec-Purpose` values mark a prefetch.
 */

const SECRET = "an-edge-test-hs256-secret-key-0123456789";
const ORIGIN = "https://app.test";

/** A signed dashboard access token whose validity window spans now, with claim overrides. */
function dashboardToken(overrides: Record<string, unknown> = {}): string {
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object): string =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
    sub: "u_1",
    jti: "jti-1",
    tenantId: "t_1",
    role: "member",
    type: "dashboard",
    status: "ACTIVE",
    mfaEnabled: true,
    mfaVerified: false,
    iat: now - 10,
    exp: now + 3600,
    ...overrides,
  })}`;
  return `${input}.${createHmac("sha256", SECRET).update(input).digest("base64url")}`;
}

/** A navigation to `path` carrying `token` as the access cookie. */
function signedIn(path: string, token: string): NextRequest {
  return new NextRequest(`${ORIGIN}${path}`, {
    headers: { cookie: `access_token=${token}` },
  });
}

/** The redirect target of a proxy response. */
function location(response: { headers: Headers }): URL {
  const value = response.headers.get("location");
  if (value === null) throw new Error("expected a redirect");
  return new URL(value);
}

describe("createAuthProxy — resolved defaults", () => {
  // With nothing configured, no path is public, no role rule applies and no status is blocked.
  it("resolves the list options to empty lists", () => {
    const { config } = createAuthProxy({});

    expect(config.publicPaths).toEqual([]);
    expect(config.roleRules).toEqual([]);
    expect(config.blockedStatuses).toEqual([]);
  });
});

describe("createAuthProxy — refusal reasons", () => {
  // A blocked account is sent to sign-in with the reason that names it.
  it("redirects a blocked status with reason=blocked", async () => {
    const { proxy } = createAuthProxy({
      accessTokenSecret: SECRET,
      blockedStatuses: ["BANNED"],
    });

    const target = location(await proxy(signedIn("/home", dashboardToken({ status: "BANNED" }))));

    expect(target.pathname).toBe("/login");
    expect(target.searchParams.get("reason")).toBe("blocked");
  });

  // A role the rule does not admit is sent to sign-in with the reason that names it.
  it("redirects a role outside the rule with reason=forbidden", async () => {
    const { proxy } = createAuthProxy({
      accessTokenSecret: SECRET,
      roleRules: [{ pathPrefix: "/admin", roles: ["admin"] }],
    });

    const target = location(await proxy(signedIn("/admin/users", dashboardToken())));

    expect(target.pathname).toBe("/login");
    expect(target.searchParams.get("reason")).toBe("forbidden");
  });

  // A rule governs the paths that start with its prefix, not the ones that end with it.
  it("does not apply a rule to a path that only ends with its prefix", async () => {
    const { proxy } = createAuthProxy({
      accessTokenSecret: SECRET,
      roleRules: [{ pathPrefix: "/admin", roles: ["admin"] }],
    });

    const response = await proxy(signedIn("/reports/admin", dashboardToken()));

    expect(response.status).toBe(200);
  });
});

describe("toSameOriginPath", () => {
  // Anything that is not a plain same-origin path collapses to the root, never to an empty string.
  it.each(["x", "//evil.test", "/\\evil.test", "/a\nb"])("reduces %j to /", (path) => {
    expect(toSameOriginPath(path)).toBe("/");
  });

  // A plain path is returned as given.
  it("keeps a plain path", () => {
    expect(toSameOriginPath("/a/b?c=1#d")).toBe("/a/b?c=1#d");
  });
});

describe("resolveSafeDestination", () => {
  // Every refused input falls back to the login path, including authorities naming this origin.
  it.each([
    ["null", null],
    ["undefined", undefined],
    ["an empty string", ""],
    ["a relative path", "next"],
    ["a protocol-relative URL to this host", "//app.test/next"],
    ["a backslash authority to this host", "/\\app.test/next"],
    ["an absolute URL", "https://evil.test/next"],
  ])("falls back for %s", (_name, raw) => {
    expect(resolveSafeDestination(raw, ORIGIN, "/login")).toBe("/login");
  });

  // Doubled slashes or a backslash at the end of a path do not make it an authority.
  it.each([
    ["/ok//", "/ok//"],
    ["/ok/\\", "/ok//"],
    ["/a?b=1#c", "/a?b=1#c"],
  ])("resolves %j to %j", (raw, expected) => {
    expect(resolveSafeDestination(raw, ORIGIN, "/login")).toBe(expected);
  });
});

describe("parseSetCookieHeader", () => {
  // Whitespace around the pair, the `=` signs and the attributes is not part of any value.
  it("trims around every name, value and attribute", () => {
    expect(parseSetCookieHeader("  sid = abc ;  Path = /app ; Domain= app.test ")).toEqual({
      name: "sid",
      value: "abc",
      path: "/app",
      domain: "app.test",
    });
  });

  // Empty segments before the pair are skipped rather than taken as the pair.
  it("skips empty leading segments", () => {
    expect(parseSetCookieHeader("  ;sid=abc").name).toBe("sid");
  });

  // An attribute without `=` carries an empty value.
  it("reads a bare Path as an empty path", () => {
    expect(parseSetCookieHeader("sid=abc; Path").path).toBe("");
  });

  // Only the attributes after the pair are attributes: a cookie named like one sets nothing.
  it("does not read the pair as an attribute", () => {
    expect(parseSetCookieHeader("Secure=1")).toEqual({
      name: "Secure",
      value: "1",
    });
  });

  // An unknown attribute is ignored.
  it("ignores an unknown attribute", () => {
    expect(parseSetCookieHeader("sid=abc; Priority=High")).toEqual({
      name: "sid",
      value: "abc",
    });
  });

  // A header with no pair at all has an empty name.
  it.each(["", " ; ", "=abc"])("returns an empty name for %j", (raw) => {
    expect(parseSetCookieHeader(raw)).toEqual({ name: "" });
  });
});

describe("dedupeSetCookieHeaders", () => {
  // The last value set for a name wins.
  it("keeps the latest header per cookie name", () => {
    expect(dedupeSetCookieHeaders(["a=1; Path=/", "b=1", "a=2; Path=/"])).toEqual([
      "a=2; Path=/",
      "b=1",
    ]);
  });

  // Headers with no name cannot be compared by name, so each one is kept.
  it("keeps every nameless header", () => {
    expect(dedupeSetCookieHeaders(["=x", "=y"])).toEqual(["=x", "=y"]);
  });
});

describe("isBackgroundRequest — Sec-Purpose", () => {
  // A prefetch is a background request; any other purpose is not.
  it.each([
    ["prefetch;prerender", true],
    ["prerender", false],
  ])("reads Sec-Purpose %j as %s", (value, expected) => {
    const request = new NextRequest(`${ORIGIN}/x`, {
      headers: { "Sec-Purpose": value },
    });

    expect(isBackgroundRequest(request)).toBe(expected);
  });
});
