import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthClientError, createAuthClient, createAuthFetch } from "../src/client/index";

/**
 * Transport edges of the client: how each `fetch` input shape is normalized, how headers,
 * signals and the timeout are applied, and how a failure body that is not the error envelope
 * is reported.
 */

/** A `fetch` double that records its calls and answers from `respond`. */
function stubFetch(respond: (url: string) => Promise<Response>) {
  const mock = vi.fn((url: string, init?: RequestInit) => {
    void init;
    return respond(url);
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

/** The `[url, init]` pair of the call at `index`, failing the test when there is none. */
function callAt(mock: ReturnType<typeof stubFetch>, index = 0): [string, RequestInit] {
  const call = mock.mock.calls.at(index);
  if (call === undefined) throw new Error(`expected a fetch call at index ${index}`);
  const [url, init] = call;
  return [url, init ?? {}];
}

/** The signal a recorded call was made with. */
function signalOf(init: RequestInit): AbortSignal {
  if (!init.signal) throw new Error("expected the request to carry a signal");
  return init.signal;
}

/** A 200 response with an empty JSON object. */
async function ok(): Promise<Response> {
  return new Response("{}", { status: 200 });
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("createAuthFetch — request normalization", () => {
  // A URL instance must be requested by its serialized form.
  it("requests the serialized form of a URL input", async () => {
    const mock = stubFetch(ok);

    await createAuthFetch({ timeout: 0 })(new URL("https://api.test/auth/me?x=1"));

    expect(callAt(mock)[0]).toBe("https://api.test/auth/me?x=1");
  });

  // A Request instance must be requested at its own URL.
  it("requests the url of a Request input", async () => {
    const mock = stubFetch(ok);

    await createAuthFetch({ timeout: 0 })(new Request("https://api.test/things"));

    expect(new Request(...callAt(mock)).url).toBe("https://api.test/things");
  });

  // Per-request headers override defaults while the other defaults survive.
  it("lets per-request headers win over the defaults", async () => {
    const mock = stubFetch(ok);
    const authFetch = createAuthFetch({
      timeout: 0,
      defaultHeaders: { "Content-Type": "application/json", "x-app": "web" },
    });

    await authFetch("/things", { headers: { "content-type": "text/plain" } });

    const headers = new Headers(callAt(mock)[1].headers);
    expect(headers.get("content-type")).toBe("text/plain");
    expect(headers.get("x-app")).toBe("web");
  });
});

describe("createAuthFetch — timeout and signals", () => {
  // With no option the request is still bounded, at thirty seconds.
  it("aborts a request at the default 30 second timeout", async () => {
    vi.useFakeTimers();
    const mock = stubFetch(() => new Promise<Response>(() => {}));

    void createAuthFetch()("/things");
    const signal = signalOf(callAt(mock)[1]);
    await vi.advanceTimersByTimeAsync(29_999);
    expect(signal.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);

    expect(signal.aborted).toBe(true);
  });

  // The caller keeps the ability to cancel while the timeout is armed.
  it("aborts the request signal when the caller aborts and a timeout is armed", async () => {
    const mock = stubFetch(() => new Promise<Response>(() => {}));
    const caller = new AbortController();

    void createAuthFetch({ timeout: 30_000 })("/things", { signal: caller.signal });
    const signal = signalOf(callAt(mock)[1]);
    expect(signal.aborted).toBe(false);
    caller.abort();

    expect(signal.aborted).toBe(true);
  });
});

describe("createAuthFetch — failed refresh transport", () => {
  // A refresh that cannot reach the server counts as failed: the host is told and the
  // original 401 is what the caller sees.
  it("surfaces the original 401 when the refresh request itself rejects", async () => {
    const original = new Response("", { status: 401 });
    stubFetch(async (url) => {
      if (url === "/api/auth/client-refresh") throw new TypeError("offline");
      return original;
    });
    const onSessionExpired = vi.fn();

    const response = await createAuthFetch({ timeout: 0, onSessionExpired })("/things");

    expect(response).toBe(original);
    expect(onSessionExpired).toHaveBeenCalledTimes(1);
  });
});

describe("createAuthClient — failure bodies outside the error envelope", () => {
  // Anything that is not `{ error: { code, message } }` leaves only the HTTP status, so no
  // field of the body may be presented as a server error code.
  it.each([
    ["a JSON string", '"nope"'],
    ["JSON null", "null"],
    ["a string `error` member", '{"error":"nope"}'],
    ["a null `error` member", '{"error":null}'],
    ["an error without a message", '{"error":{"code":"auth.x"}}'],
  ])("reports only the status for %s", async (_name, body) => {
    stubFetch(async () => new Response(body, { status: 400, statusText: "Bad Request" }));
    const client = createAuthClient({ baseUrl: "https://api.test", timeout: 0 });

    const failure = await client.logout().catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(AuthClientError);
    expect(failure).toMatchObject({ message: "Bad Request", status: 400 });
    expect(failure).toHaveProperty("code", undefined);
  });
});
