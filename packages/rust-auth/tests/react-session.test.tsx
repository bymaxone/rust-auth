import { act, cleanup, renderHook } from "@testing-library/react";
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthClient } from "../src/client/index";
import { AuthProvider, useAuth, useSession } from "../src/react/index";
import type { AuthUserClient } from "../src/shared/auth-user.types";

/**
 * Interval revalidation, the expiry notification, and the pass-through actions of `useAuth`.
 */

/** A safe-user fixture. */
const USER: AuthUserClient = {
  id: "u_1",
  email: "user@example.com",
  name: "User One",
  role: "member",
  status: "ACTIVE",
  tenantId: "t_1",
  emailVerified: true,
  mfaEnabled: false,
  lastLoginAt: null,
  createdAt: "2026-01-01T00:00:00Z",
};

const RESULT = { user: USER, accessToken: "a", refreshToken: "r" };

/** A fake client whose calls are all observable. */
function fakeClient() {
  return {
    login: vi.fn<AuthClient["login"]>(async () => RESULT),
    register: vi.fn<AuthClient["register"]>(async () => RESULT),
    logout: vi.fn<AuthClient["logout"]>(async () => undefined),
    refresh: vi.fn<AuthClient["refresh"]>(async () => RESULT),
    getMe: vi.fn<AuthClient["getMe"]>(async () => USER),
    mfaChallenge: vi.fn<AuthClient["mfaChallenge"]>(async () => RESULT),
    forgotPassword: vi.fn<AuthClient["forgotPassword"]>(async () => undefined),
    resetPassword: vi.fn<AuthClient["resetPassword"]>(async () => undefined),
  };
}

/** Mount both hooks under a provider and let the mount-time validation settle. */
async function mounted(
  client: AuthClient,
  props: { revalidateInterval?: number; onSessionExpired?: () => void } = {},
) {
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <AuthProvider client={client} {...props}>
      {children}
    </AuthProvider>
  );
  const hook = renderHook(() => ({ session: useSession(), auth: useAuth() }), { wrapper });
  await act(() => vi.advanceTimersByTimeAsync(0));
  return hook;
}

/** Advance the fake clock inside `act`. */
async function advance(ms: number): Promise<void> {
  await act(() => vi.advanceTimersByTimeAsync(ms));
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("AuthProvider — interval revalidation", () => {
  // With no prop the session is rechecked every five minutes.
  it("revalidates at the default 300000 ms cadence", async () => {
    const client = fakeClient();
    await mounted(client);

    await advance(299_999);
    expect(client.getMe).toHaveBeenCalledTimes(1);
    await advance(1);

    expect(client.getMe).toHaveBeenCalledTimes(2);
  });

  // Unmounting must stop the timer, or a gone provider keeps calling the backend.
  it("stops revalidating after unmount", async () => {
    const client = fakeClient();
    const hook = await mounted(client, { revalidateInterval: 1000 });
    await advance(1000);
    expect(client.getMe).toHaveBeenCalledTimes(2);

    hook.unmount();
    await advance(5000);

    expect(client.getMe).toHaveBeenCalledTimes(2);
  });

  // Expiry is announced on the authenticated-to-anonymous transition only, not on every
  // failed check after it.
  it("notifies expiry once when an authenticated session is lost", async () => {
    const client = fakeClient();
    const onSessionExpired = vi.fn();
    const hook = await mounted(client, { revalidateInterval: 1000, onSessionExpired });
    client.getMe.mockRejectedValue(new Error("401"));

    await advance(1000);
    await advance(1000);

    expect(onSessionExpired).toHaveBeenCalledTimes(1);
    expect(hook.result.current.session.status).toBe("unauthenticated");
    expect(hook.result.current.session.user).toBeNull();
  });
});

describe("useAuth actions", () => {
  // A named tenant is passed through to the backend unchanged.
  it("sends the tenant given to login", async () => {
    const client = fakeClient();
    const hook = await mounted(client, { revalidateInterval: 0 });

    await act(async () => {
      await hook.result.current.auth.login("a@b.c", "pw", { tenantId: "t_9" });
    });

    expect(client.login).toHaveBeenCalledWith({ email: "a@b.c", password: "pw", tenantId: "t_9" });
  });

  // Registration resolves the backend result and then rereads the session.
  it("registers, returns the result and revalidates", async () => {
    const client = fakeClient();
    const hook = await mounted(client, { revalidateInterval: 0 });
    const data = { email: "a@b.c", password: "pw", name: "A" };

    const result = await act(() => hook.result.current.auth.register(data));

    expect(result).toBe(RESULT);
    expect(client.register).toHaveBeenCalledWith(data);
    expect(client.getMe).toHaveBeenCalledTimes(2);
  });

  // A successful logout rereads the session so the UI reflects it.
  it("revalidates after a successful logout", async () => {
    const client = fakeClient();
    const hook = await mounted(client, { revalidateInterval: 0 });

    await act(() => hook.result.current.auth.logout());

    expect(client.logout).toHaveBeenCalledTimes(1);
    expect(client.getMe).toHaveBeenCalledTimes(2);
  });

  // The password actions are pure pass-throughs with the caller's arguments.
  it("passes the password reset calls to the client", async () => {
    const client = fakeClient();
    const hook = await mounted(client, { revalidateInterval: 0 });
    const reset = { email: "a@b.c", newPassword: "new", token: "tok" };

    await act(async () => {
      await hook.result.current.auth.forgotPassword("a@b.c", "t_1");
      await hook.result.current.auth.resetPassword(reset);
    });

    expect(client.forgotPassword).toHaveBeenCalledWith("a@b.c", "t_1");
    expect(client.resetPassword).toHaveBeenCalledWith(reset);
  });
});
