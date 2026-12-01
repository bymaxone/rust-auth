import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createLogoutHandler } from "../src/nextjs/handlers";
import { NO_STORE_CACHE_CONTROL, parseSetCookieHeader } from "../src/nextjs/proxy";

/**
 * The exact cookies a logout clears and which `Sec-Fetch-Site` values the handlers admit: a
 * clear is matched by the browser on name, domain and path, so each attribute is part of the
 * contract, not decoration.
 */

const BACKEND = "https://api.example.com";

/** A logout request, optionally announcing a `Sec-Fetch-Site`. */
function logoutRequest(fetchSite?: string): NextRequest {
  const headers: Record<string, string> = { cookie: "refresh_token=r_1" };
  if (fetchSite !== undefined) headers["sec-fetch-site"] = fetchSite;
  return new NextRequest("https://app.example.com/api/auth/logout", { method: "POST", headers });
}

/** Every `Set-Cookie` on a response, parsed. */
function clearedCookies(response: { headers: Headers }) {
  return response.headers.getSetCookie().map(parseSetCookieHeader);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("createLogoutHandler — the cleared cookies", () => {
  // Each session cookie is emptied, expired at once, at its own path and on the configured domain.
  it("expires every session cookie at its path and domain", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 200 })));

    const response = await createLogoutHandler({
      backendUrl: BACKEND,
      cookieDomain: "example.com",
    })(logoutRequest());

    const expected = { value: "", maxAge: 0, domain: "example.com" };
    expect(clearedCookies(response)).toEqual([
      expect.objectContaining({ name: "access_token", path: "/", ...expected }),
      expect.objectContaining({ name: "has_session", path: "/", ...expected }),
      expect.objectContaining({ name: "refresh_token", path: "/auth", ...expected }),
    ]);
  });
});

describe("createLogoutHandler — Sec-Fetch-Site", () => {
  // Only a user-initiated navigation (none) and the app calling itself (same-origin) are admitted.
  it.each(["none", "same-origin"])("admits %s", async (fetchSite) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 200 })));

    const response = await createLogoutHandler({ backendUrl: BACKEND })(logoutRequest(fetchSite));

    expect(response.status).toBe(200);
  });

  // Every other caller, same-site (another origin on the same registrable domain) included, gets
  // a bare, uncacheable 403 that clears nothing.
  it.each(["cross-site", "same-site"])("refuses %s without caching", async (fetchSite) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 200 })));

    const response = await createLogoutHandler({ backendUrl: BACKEND })(logoutRequest(fetchSite));

    expect(response.status).toBe(403);
    expect(response.headers.get("cache-control")).toBe(NO_STORE_CACHE_CONTROL);
    expect(response.headers.getSetCookie()).toEqual([]);
  });
});
