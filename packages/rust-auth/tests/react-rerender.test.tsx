import { act, cleanup, renderHook } from "@testing-library/react";
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthClient } from "../src/client/index";
import { AuthProvider, useAuth, useAuthStatus, useSession } from "../src/react/index";
import type { AuthUserClient } from "../src/shared/auth-user.types";

/**
 * What the provider and its hooks expose in each status, when the session was last validated,
 * which logout failures are looked behind, and that a re-render with a new client, callback or
 * interval takes effect instead of leaving the first one bound.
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

const NOW = new Date("2026-06-01T12:00:00Z");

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

/** The provider props a test may change between renders. */
interface Props {
  client: AuthClient;
  onSessionExpired?: () => void;
  revalidateInterval?: number;
}

/** Mount every hook under a provider whose props are read from `props` on each render. */
function mount(props: Props) {
  const wrapper = ({ children }: { children: React.ReactNode }) => (
    <AuthProvider {...props}>{children}</AuthProvider>
  );
  return renderHook(() => ({ session: useSession(), auth: useAuth(), status: useAuthStatus() }), {
    wrapper,
  });
}

/** Let pending promises and timers up to `ms` settle inside `act`. */
async function settle(ms = 0): Promise<void> {
  await act(() => vi.advanceTimersByTimeAsync(ms));
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("AuthProvider — the flags in each status", () => {
  // Before the first validation settles, the session is loading and not authenticated.
  it("reports loading before the first validation", () => {
    const hook = mount({ client: fakeClient() });

    expect(hook.result.current.session.status).toBe("loading");
    expect(hook.result.current.session.isLoading).toBe(true);
    expect(hook.result.current.session.lastValidation).toBeNull();
    expect(hook.result.current.status).toEqual({ isAuthenticated: false, isLoading: true });
  });

  // A validated session is authenticated and no longer loading, stamped with the check's time.
  it("reports authenticated after a successful validation", async () => {
    const hook = mount({ client: fakeClient() });
    await settle();

    expect(hook.result.current.session.isLoading).toBe(false);
    expect(hook.result.current.session.lastValidation).toEqual(NOW);
    expect(hook.result.current.status).toEqual({ isAuthenticated: true, isLoading: false });
  });

  // A refused session is neither authenticated nor loading, and the failed check is stamped too.
  it("reports unauthenticated after a failed validation", async () => {
    const client = fakeClient();
    client.getMe.mockRejectedValue(new Error("401"));
    const hook = mount({ client });
    await settle();

    expect(hook.result.current.session.isLoading).toBe(false);
    expect(hook.result.current.session.lastValidation).toEqual(NOW);
    expect(hook.result.current.status).toEqual({ isAuthenticated: false, isLoading: false });
  });
});

describe("AuthProvider — the expiry notification", () => {
  // A session that was never authenticated has nothing to expire.
  it("does not fire on a first load that is unauthenticated", async () => {
    const client = fakeClient();
    client.getMe.mockRejectedValue(new Error("401"));
    const onSessionExpired = vi.fn();
    mount({ client, onSessionExpired });
    await settle();

    expect(onSessionExpired).not.toHaveBeenCalled();
  });
});

describe("useAuth — a logout failure that is not a refusal", () => {
  // A 429 means the server did not act, so the held session is kept rather than revalidated.
  it("rejects without revalidating", async () => {
    const client = fakeClient();
    client.logout.mockRejectedValue({ status: 429 });
    const hook = mount({ client });
    await settle();

    await act(() => expect(hook.result.current.auth.logout()).rejects.toEqual({ status: 429 }));

    expect(client.getMe).toHaveBeenCalledTimes(1);
  });

  // Only a numeric 4xx status is a refusal; a status carried as a string is not read as one.
  it("rejects without revalidating when the status is not a number", async () => {
    const client = fakeClient();
    client.logout.mockRejectedValue({ status: "404" });
    const hook = mount({ client });
    await settle();

    await act(() => expect(hook.result.current.auth.logout()).rejects.toEqual({ status: "404" }));

    expect(client.getMe).toHaveBeenCalledTimes(1);
  });

  // A refusal starts at 400: a status just below it is not looked behind.
  it("rejects without revalidating when the status is below 400", async () => {
    const client = fakeClient();
    client.logout.mockRejectedValue({ status: 399 });
    const hook = mount({ client });
    await settle();

    await act(() => expect(hook.result.current.auth.logout()).rejects.toEqual({ status: 399 }));

    expect(client.getMe).toHaveBeenCalledTimes(1);
  });
});

describe("AuthProvider — a re-render with new props", () => {
  // A new client is validated against at once and every action goes to it.
  it("validates with and acts through the new client", async () => {
    const props: Props = { client: fakeClient(), revalidateInterval: 0 };
    const hook = mount(props);
    await settle();
    const next = fakeClient();
    props.client = next;
    hook.rerender();
    await settle();

    expect(next.getMe).toHaveBeenCalledTimes(1);

    const { auth } = hook.result.current;
    await act(async () => {
      await auth.login("user@example.com", "pw");
      await auth.register({ email: "user@example.com", password: "pw", name: "User One" });
      await auth.logout();
      await auth.forgotPassword("user@example.com");
      await auth.resetPassword({ email: "user@example.com", token: "t", newPassword: "pw2" });
    });

    expect(next.getMe).toHaveBeenCalled();
    expect(next.login).toHaveBeenCalledTimes(1);
    expect(next.register).toHaveBeenCalledTimes(1);
    expect(next.logout).toHaveBeenCalledTimes(1);
    expect(next.forgotPassword).toHaveBeenCalledTimes(1);
    expect(next.resetPassword).toHaveBeenCalledTimes(1);
  });

  // A replaced expiry callback is the one told when the session later expires.
  it("notifies the new expiry callback", async () => {
    const client = fakeClient();
    const first = vi.fn();
    const second = vi.fn();
    const props: Props = { client, onSessionExpired: first, revalidateInterval: 0 };
    const hook = mount(props);
    await settle();
    props.onSessionExpired = second;
    hook.rerender();
    await settle();
    client.getMe.mockRejectedValue(new Error("401"));

    await act(() => hook.result.current.session.refresh());

    expect(second).toHaveBeenCalledTimes(1);
    expect(first).not.toHaveBeenCalled();
  });

  // Turning the interval off stops the revalidation the first interval started.
  it("stops revalidating when the interval is set to zero", async () => {
    const client = fakeClient();
    const props: Props = { client, revalidateInterval: 1_000 };
    const hook = mount(props);
    await settle();
    props.revalidateInterval = 0;
    hook.rerender();
    await settle(5_000);

    expect(client.getMe).toHaveBeenCalledTimes(1);
  });
});
