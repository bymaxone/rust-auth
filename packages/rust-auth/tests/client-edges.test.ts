import { afterEach, describe, expect, it, vi } from "vitest";

import {
  AuthClientError,
  createAuthClient,
  createAuthFetch,
} from "../src/client/index";

/**
 * Edges of the client transport that a happy-path test does not pin: which URLs are rebased
 * onto `baseUrl`, what the refresh request looks like, when the timeout is armed and
 * released, how a caller's abort reason travels, and which failure bodies count as the
 * error envelope.
 */

/** A `fetch` double that records its calls and answers from `respond`. */
function stubFetch(
  respond: (url: string, init: RequestInit) => Promise<Response>,
) {
  const mock = vi.fn((url: string, init?: RequestInit) =>
    respond(url, init ?? {}),
  );
  vi.stubGlobal("fetch", mock);
  return mock;
}

/** The `[url, init]` pair of the call at `index`, failing the test when there is none. */
function callAt(
  mock: ReturnType<typeof stubFetch>,
  index = 0,
): [string, RequestInit] {
  const call = mock.mock.calls.at(index);
  if (call === undefined)
    throw new Error(`expected a fetch call at index ${index}`);
  const [url, init] = call;
  return [url, init ?? {}];
}

/** The URLs of every recorded call, in order. */
function urlsOf(mock: ReturnType<typeof stubFetch>): string[] {
  return mock.mock.calls.map(([url]) => url);
}

/** A response with `status` and an empty JSON object body. */
function status(code: number): Promise<Response> {
  return Promise.resolve(new Response("{}", { status: code }));
}

const REFRESH = "/api/auth/client-refresh";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("createAuthFetch — base URL resolution", () => {
  // Without a baseUrl a relative path is requested exactly as given.
  it("leaves a relative path untouched when no baseUrl is configured", async () => {
    const mock = stubFetch(() => status(200));

    await createAuthFetch({ timeout: 0 })("things?a=1");

    expect(callAt(mock)[0]).toBe("things?a=1");
  });

  // With a baseUrl, absolute and protocol-relative URLs still pass through, and only a
  // relative path is rebased — including one whose query merely contains a URL.
  it.each([
    ["an https URL", "https://other.test/x", "https://other.test/x"],
    ["a custom scheme", "web+app://open/x", "web+app://open/x"],
    ["a protocol-relative URL", "//cdn.test/x", "//cdn.test/x"],
    ["a relative path", "things", "https://api.test/things"],
    ["a root-relative path", "/things", "https://api.test/things"],
    [
      "a path whose query holds a URL",
      "things?next=https://app.test",
      "https://api.test/things?next=https://app.test",
    ],
    [
      "a scheme that does not start with a letter",
      "1x://y",
      "https://api.test/1x://y",
    ],
  ])("resolves %s against the baseUrl", async (_name, input, expected) => {
    const mock = stubFetch(() => status(200));

    await createAuthFetch({ baseUrl: "https://api.test/", timeout: 0 })(input);

    expect(callAt(mock)[0]).toBe(expected);
  });
});

describe("createAuthFetch — the refresh request", () => {
  // The refresh is a credentialed JSON POST to the same-origin endpoint.
  it("posts with credentials and the JSON content type", async () => {
    const mock = stubFetch((url) => status(url === REFRESH ? 200 : 401));

    await createAuthFetch({ baseUrl: "https://api.test", timeout: 0 })(
      "/things",
    );

    const [url, init] = callAt(mock, 1);
    expect(url).toBe(REFRESH);
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(new Headers(init.headers).get("content-type")).toBe(
      "application/json",
    );
  });

  // An absolute refresh endpoint is used verbatim, and a relative one is rebased.
  it.each([
    [
      "an absolute endpoint",
      "https://app.test/refresh",
      "https://app.test/refresh",
    ],
    [
      "a relative endpoint",
      "client-refresh",
      "https://api.test/client-refresh",
    ],
  ])("sends the refresh to %s", async (_name, refreshEndpoint, expected) => {
    const mock = stubFetch((url) => status(url === expected ? 200 : 401));

    await createAuthFetch({
      baseUrl: "https://api.test",
      refreshEndpoint,
      timeout: 0,
    })("/things");

    expect(callAt(mock, 1)[0]).toBe(expected);
  });

  // Only a 401 starts a refresh; any other failure is returned as is.
  it.each([403, 500])("does not refresh on a %i", async (code) => {
    const mock = stubFetch(() => status(code));

    const response = await createAuthFetch({ timeout: 0 })("/things");

    expect(response.status).toBe(code);
    expect(urlsOf(mock)).toEqual(["/things"]);
  });

  // The single flight re-arms once settled: a later 401 starts a fresh refresh.
  it("refreshes again for a 401 that arrives after the first refresh settled", async () => {
    const mock = stubFetch((url) => status(url === REFRESH ? 200 : 401));
    const authFetch = createAuthFetch({ timeout: 0 });

    await authFetch("/a");
    await authFetch("/b");

    expect(urlsOf(mock).filter((url) => url === REFRESH)).toHaveLength(2);
  });

  // A skip-listed endpoint is recognised by its path's end, whatever precedes it and
  // whatever query or fragment follows it.
  it.each([
    ["a query", "/auth/refresh?x=1"],
    ["a fragment", "/auth/refresh#f"],
    ["a query with a line break", "/auth/refresh?x=a\nb"],
    ["a prefixed mount", "https://api.test/v1/auth/refresh"],
  ])("does not refresh a skip-listed endpoint with %s", async (_name, path) => {
    const mock = stubFetch(() => status(401));

    await createAuthFetch({ timeout: 0 })(path);

    expect(urlsOf(mock)).toEqual([path]);
  });

  // A path that merely starts with a skip-listed route is protected, so it refreshes.
  it("refreshes a path that only starts with a skip-listed route", async () => {
    const mock = stubFetch((url) => status(url === REFRESH ? 200 : 401));

    await createAuthFetch({ timeout: 0 })("/auth/refresh/extra");

    expect(urlsOf(mock)).toContain(REFRESH);
  });
});

describe("createAuthFetch — the JSON content type on a null body", () => {
  // An explicit null body is no body, so the JSON default applies.
  it("sends the JSON content type", async () => {
    const mock = stubFetch(() => status(200));

    await createAuthFetch({ timeout: 0 })("/things", { body: null });

    expect(new Headers(callAt(mock)[1].headers).get("content-type")).toBe(
      "application/json",
    );
  });
});

describe("createAuthFetch — the timeout", () => {
  // A zero timeout arms no timer and attaches no signal of its own.
  it("arms nothing when the timeout is zero", async () => {
    vi.useFakeTimers();
    const mock = stubFetch(() => status(200));

    await createAuthFetch({ timeout: 0 })("/things");

    expect(callAt(mock)[1].signal).toBeUndefined();
    expect(vi.getTimerCount()).toBe(0);
  });

  // A finished request releases its timer instead of leaving it to fire later.
  it("clears the timer once the request settles", async () => {
    vi.useFakeTimers();
    stubFetch(() => status(200));

    await createAuthFetch()("/things");

    expect(vi.getTimerCount()).toBe(0);
  });

  // With the native combinator, the request is aborted with the caller's own reason.
  it("carries the caller's abort reason onto the request signal", async () => {
    const mock = stubFetch(() => new Promise<Response>(() => {}));
    const caller = new AbortController();

    void createAuthFetch({ timeout: 30_000 })("/things", {
      signal: caller.signal,
    });
    caller.abort("navigated away");

    expect(callAt(mock)[1].signal?.reason).toBe("navigated away");
  });
});

describe("createAuthClient — the request shapes", () => {
  // `refresh()` is a POST, never the GET a bare call would make.
  it("posts the refresh call", async () => {
    const mock = stubFetch(() =>
      Promise.resolve(
        new Response('{"user":{},"accessToken":"a"}', { status: 200 }),
      ),
    );

    await createAuthClient({
      baseUrl: "https://api.test",
      timeout: 0,
    }).refresh();

    expect(callAt(mock)[1].method).toBe("POST");
  });
});

describe("createAuthClient — failure messages", () => {
  // With no status text and no envelope, the error still carries a readable message.
  it("falls back to a generic message", async () => {
    stubFetch(() => Promise.resolve(new Response("", { status: 502 })));

    const failure = await createAuthClient({
      baseUrl: "https://api.test",
      timeout: 0,
    })
      .logout()
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(AuthClientError);
    expect(failure).toMatchObject({ message: "Request failed", status: 502 });
  });

  // Only an envelope with a string code AND a string message is the server's error.
  it.each([
    ["a number", "5"],
    ["an error without a code", '{"error":{"message":"m"}}'],
    ["a numeric code", '{"error":{"code":1,"message":"m"}}'],
    ["a numeric message", '{"error":{"code":"auth.x","message":1}}'],
  ])("reports only the status for %s", async (_name, body) => {
    stubFetch(() =>
      Promise.resolve(new Response(body, { status: 400, statusText: "Bad" })),
    );

    const failure = await createAuthClient({
      baseUrl: "https://api.test",
      timeout: 0,
    })
      .logout()
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(AuthClientError);
    expect(failure).toMatchObject({ message: "Bad", status: 400 });
    expect(failure).toHaveProperty("code", undefined);
  });

  // The envelope's message and code are what the caller sees.
  it("reports the envelope's message and code", async () => {
    stubFetch(() =>
      Promise.resolve(
        new Response('{"error":{"code":"auth.x","message":"denied"}}', {
          status: 403,
          statusText: "Forbidden",
        }),
      ),
    );

    const failure = await createAuthClient({
      baseUrl: "https://api.test",
      timeout: 0,
    })
      .logout()
      .catch((error: unknown) => error);

    expect(failure).toMatchObject({
      message: "denied",
      status: 403,
      code: "auth.x",
    });
  });
});
