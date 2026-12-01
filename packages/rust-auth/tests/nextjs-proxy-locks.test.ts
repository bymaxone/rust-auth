import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { DecodedToken } from "../src/nextjs/jwt";
import { createAuthProxy } from "../src/nextjs/proxy";

/**
 * The proxy's own checks on a verifier result, exercised with a stand-in verifier so that each
 * holds even when the verifier answers something the wasm verifier never would: no verification
 * is attempted without a token and a secret, an unverified result is refused whatever claims it
 * carries, and a verified result is refused once it has expired.
 */

const verifier = vi.hoisted(() => ({
  result: null as DecodedToken | null,
  calls: 0,
}));

vi.mock("../src/nextjs/jwt", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/nextjs/jwt")>()),
  verifyJwtToken: async (): Promise<DecodedToken> => {
    verifier.calls += 1;
    return verifier.result ?? { isValid: false, signatureVerified: false };
  },
}));

const SECRET = "an-edge-test-hs256-secret-key-0123456789";

/** Access-token claims expiring `expiresIn` seconds from now. */
function claims(expiresIn: number): DecodedToken["payload"] {
  const now = Math.floor(Date.now() / 1000);
  return {
    sub: "admin_1",
    jti: "jti-1",
    role: "super_admin",
    type: "platform",
    mfaEnabled: true,
    mfaVerified: true,
    iat: now - 10,
    exp: now + expiresIn,
  };
}

/** A navigation to a protected route carrying an access cookie. */
function withToken(): NextRequest {
  return new NextRequest("https://app.test/admin", {
    headers: { cookie: "access_token=t" },
  });
}

beforeEach(() => {
  verifier.result = null;
  verifier.calls = 0;
});

describe("createAuthProxy — no verification without a secret", () => {
  // A missing or empty secret is unauthenticated before any verifier is consulted.
  it.each([
    ["no secret", {}],
    ["an empty secret", { accessTokenSecret: "" }],
  ])("redirects with %s and never calls the verifier", async (_name, config) => {
    verifier.result = {
      isValid: true,
      signatureVerified: true,
      payload: claims(3600),
    };

    const response = await createAuthProxy(config).proxy(withToken());

    expect(response.status).toBe(307);
    expect(verifier.calls).toBe(0);
  });

  // Without an access cookie there is nothing to verify.
  it("redirects without a token and never calls the verifier", async () => {
    verifier.result = {
      isValid: true,
      signatureVerified: true,
      payload: claims(3600),
    };

    const response = await createAuthProxy({ accessTokenSecret: SECRET }).proxy(
      new NextRequest("https://app.test/admin"),
    );

    expect(response.status).toBe(307);
    expect(verifier.calls).toBe(0);
  });
});

describe("createAuthProxy — checks on the verifier result", () => {
  // Admission needs a checked signature: unexpired access claims alone are refused.
  it("redirects claims whose signature was not verified", async () => {
    verifier.result = {
      isValid: true,
      signatureVerified: false,
      payload: claims(3600),
    };

    const response = await createAuthProxy({ accessTokenSecret: SECRET }).proxy(withToken());

    expect(response.status).toBe(307);
  });

  // A verified token is still refused once its expiry has passed.
  it("redirects verified claims that have expired", async () => {
    verifier.result = {
      isValid: true,
      signatureVerified: true,
      payload: claims(-1),
    };

    const response = await createAuthProxy({ accessTokenSecret: SECRET }).proxy(withToken());

    expect(response.status).toBe(307);
  });

  // The same verified, unexpired claims are admitted, so the two refusals above are the checks'.
  it("admits verified unexpired access claims", async () => {
    verifier.result = {
      isValid: true,
      signatureVerified: true,
      payload: claims(3600),
    };

    const response = await createAuthProxy({ accessTokenSecret: SECRET }).proxy(withToken());

    expect(response.status).toBe(200);
    expect(verifier.calls).toBe(1);
  });
});
