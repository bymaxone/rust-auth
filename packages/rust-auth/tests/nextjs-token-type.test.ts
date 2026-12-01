import { NextRequest } from "next/server";
import { describe, expect, it, vi } from "vitest";

import { createAuthProxy } from "../src/nextjs/proxy";
import type { DecodedToken } from "../src/nextjs/jwt";

/**
 * The proxy's own access-type guard, exercised with a stand-in verifier so that it is checked
 * independently of what the wasm verifier refuses.
 */

/** The decoded claims as wire JSON, so a shape the types forbid can be expressed. */
const verified = vi.hoisted(() => ({ claims: "" }));

vi.mock("../src/nextjs/jwt", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/nextjs/jwt")>()),
  isTokenExpired: () => false,
  verifyJwtToken: async (): Promise<DecodedToken> => ({
    isValid: true,
    signatureVerified: true,
    payload: verified.claims === "" ? undefined : JSON.parse(verified.claims),
  }),
}));

describe("createAuthProxy — verified token without a type", () => {
  // A signature alone must not authenticate: no payload, or no `type`, is refused.
  it.each(["", '{"sub":"user_1","role":"ADMIN"}'])(
    "redirects a protected route when the claims are %o",
    async (claims) => {
      verified.claims = claims;
      const { proxy } = createAuthProxy({ accessTokenSecret: "an-edge-test-hs256-secret-key-0123456789" });

      const response = await proxy(
        new NextRequest("https://app.test/admin", { headers: { cookie: "access_token=t" } }),
      );

      expect(response.status).toBe(307);
    },
  );
});
