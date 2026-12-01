import { createHmac } from "node:crypto";

import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";

import { createAuthProxy } from "../src/nextjs/proxy";

/**
 * Proxy outcomes for a platform token (which has no tenant and no status) and for the
 * silent-refresh bounce counter.
 */

const SECRET = "an-edge-test-hs256-secret-key-0123456789";

/** A signed platform access token whose validity window spans now. */
function platformToken(): string {
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
    sub: "admin_1",
    jti: "jti-1",
    role: "super_admin",
    type: "platform",
    mfaEnabled: true,
    mfaVerified: true,
    iat: now - 10,
    exp: now + 3600,
  })}`;
  return `${input}.${createHmac("sha256", SECRET).update(input).digest("base64url")}`;
}

/** The redirect target of a proxy response. */
function location(response: { headers: Headers }): URL {
  const value = response.headers.get("location");
  if (value === null) throw new Error("expected a redirect");
  return new URL(value);
}

/** An unauthenticated request that carries the live-session hint. */
function withSessionHint(url: string): NextRequest {
  return new NextRequest(url, { headers: { cookie: "has_session=1" } });
}

describe("createAuthProxy — platform token", () => {
  // A platform admin gets id and role only; caller-supplied tenant and status are dropped.
  it("forwards id and role and no tenant or status headers", async () => {
    const { proxy } = createAuthProxy({ accessTokenSecret: SECRET, blockedStatuses: ["BANNED"] });

    const response = await proxy(
      new NextRequest("https://app.test/admin", {
        headers: {
          cookie: `access_token=${platformToken()}`,
          "x-user-tenant-id": "forged",
          "x-user-status": "forged",
        },
      }),
    );

    const forwarded = (name: string) => response.headers.get(`x-middleware-request-${name}`);
    expect(response.status).toBe(200);
    expect(forwarded("x-user-id")).toBe("admin_1");
    expect(forwarded("x-user-role")).toBe("super_admin");
    expect(forwarded("x-user-tenant-id")).toBeNull();
    expect(forwarded("x-user-status")).toBeNull();
  });
});

describe("createAuthProxy — silent-refresh bounces", () => {
  // The first bounce goes to the refresh route, remembering where the user was headed.
  it("sends a hinted session to the silent-refresh route with a bounce count of one", async () => {
    const { proxy } = createAuthProxy({});

    const target = location(await proxy(withSessionHint("https://app.test/reports?page=2")));

    expect(target.pathname).toBe("/api/auth/silent-refresh");
    expect(target.searchParams.get("redirectTo")).toBe("/reports?page=2");
    expect(target.searchParams.get("_r")).toBe("1");
  });

  // The counter advances from the incoming value; junk and negatives count as zero.
  it.each([
    ["2", "3"],
    ["junk", "1"],
    ["-5", "1"],
  ])("turns an incoming count of %s into %s", async (incoming, next) => {
    const { proxy } = createAuthProxy({});

    const target = location(await proxy(withSessionHint(`https://app.test/r?_r=${incoming}`)));

    expect(target.searchParams.get("_r")).toBe(next);
  });

  // A count too long to parse to a finite number is junk as well, not an exhausted ceiling.
  it("turns an incoming count that parses to Infinity into 1", async () => {
    const { proxy } = createAuthProxy({});

    const target = location(
      await proxy(withSessionHint(`https://app.test/r?_r=${"9".repeat(400)}`)),
    );

    expect(target.pathname).toBe("/api/auth/silent-refresh");
    expect(target.searchParams.get("_r")).toBe("1");
  });

  // At the ceiling the proxy stops trying to recover, which breaks a refresh loop.
  it("goes to sign-in once the bounce ceiling is reached", async () => {
    const { proxy } = createAuthProxy({ maxRedirects: 2 });

    const target = location(await proxy(withSessionHint("https://app.test/r?_r=2")));

    expect(target.pathname).toBe("/login");
    expect(target.searchParams.get("reason")).toBe("expired");
  });
});
