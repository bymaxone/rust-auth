import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";

import { afterEach, describe, expect, it, vi } from "vitest";

import { createAuthFetch } from "../src/client/index";

/**
 * What reaches the network for a `Request` input and for each body shape. The `fetch` double
 * builds the effective request the way the platform does, so a dropped method, header, body or
 * signal shows up here, and a consumed body fails here as it would on the wire.
 */

const URL_ = "https://api.test/projects/1";

/** One request as the platform would have sent it. */
interface Sent {
  request: Request;
  body: string;
}

/** A `fetch` double answering `statuses` in order (then 200); the refresh call is a 200. */
function stubNetwork(...statuses: (number | Promise<number>)[]) {
  const sent: Sent[] = [];
  const refreshes: string[] = [];
  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      if (input === "/api/auth/client-refresh") {
        refreshes.push(String(input));
        return new Response("{}", { status: 200 });
      }
      const request = new Request(input, init);
      const body = Array.from(
        new Uint8Array(await request.clone().arrayBuffer()),
      ).join(",");
      sent.push({ request, body });
      await request.arrayBuffer();
      return new Response("{}", {
        status: await (statuses[sent.length - 1] ?? 200),
      });
    },
  );
  return { sent, refreshes };
}

/** The sent request at `index`, failing the test when there is none. */
function at(sent: Sent[], index = 0): Sent {
  const entry = sent.at(index);
  if (entry === undefined)
    throw new Error(`expected a request at index ${index}`);
  return entry;
}

setFlagsFromString("--expose-gc");
const collectGarbage: () => void = runInNewContext("gc");

/**
 * Collect whatever nothing holds. Node links a clone's signal to the original only weakly, so an
 * abort that travels through a discarded clone is lost, and only after a collection.
 */
async function collectUnreferenced(): Promise<void> {
  for (let pass = 0; pass < 5; pass += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    collectGarbage();
  }
}

/** The byte list `stubNetwork` records for a body. */
function bytes(text: string): string {
  return Array.from(new TextEncoder().encode(text)).join(",");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("createAuthFetch — a Request input", () => {
  // The method, headers and body the caller put on the Request are what goes out.
  it("keeps the method, headers and body", async () => {
    const { sent } = stubNetwork();
    const input = new Request(URL_, {
      method: "DELETE",
      headers: { "content-type": "text/plain", "x-own": "1" },
      body: "reason",
    });

    await createAuthFetch()(input);

    const { request, body } = at(sent);
    expect(request.method).toBe("DELETE");
    expect(request.url).toBe(URL_);
    expect(request.headers.get("content-type")).toBe("text/plain");
    expect(request.headers.get("x-own")).toBe("1");
    expect(request.credentials).toBe("include");
    expect(body).toBe(bytes("reason"));
  });

  // Precedence is defaults, then the Request's headers, then `init.headers`.
  it("lets the Request override the defaults and init override the Request", async () => {
    const { sent } = stubNetwork();
    const input = new Request(URL_, {
      headers: { "x-a": "request", "x-b": "request" },
    });

    await createAuthFetch({
      defaultHeaders: { "x-a": "default", "x-c": "default" },
    })(input, {
      headers: { "x-b": "init" },
    });

    const { headers } = at(sent).request;
    expect(headers.get("x-a")).toBe("request");
    expect(headers.get("x-b")).toBe("init");
    expect(headers.get("x-c")).toBe("default");
  });

  // The retry after a refresh sends the same bytes, including ones that are not UTF-8.
  it("re-sends the body byte for byte on the 401 retry", async () => {
    const { sent, refreshes } = stubNetwork(401);
    const payload = new Uint8Array([0, 255, 128, 10]);
    const input = new Request(URL_, { method: "PUT", body: payload });

    const response = await createAuthFetch()(input);

    expect(response.status).toBe(200);
    expect(refreshes).toHaveLength(1);
    expect(sent.map((entry) => entry.body)).toEqual([
      "0,255,128,10",
      "0,255,128,10",
    ]);
    expect(at(sent, 1).request.method).toBe("PUT");
  });

  // The caller still holds the Request, so its abort must arrive, with the timeout on or off.
  it.each([30_000, 0])(
    "honors the Request's abort signal with timeout %i",
    async (timeout) => {
      const { sent } = stubNetwork(401);
      const controller = new AbortController();
      const input = new Request(URL_, { signal: controller.signal });

      await createAuthFetch({ timeout })(input);
      await collectUnreferenced();
      controller.abort();

      expect(input.signal.aborted).toBe(true);
      expect(sent.map((entry) => entry.request.signal.aborted)).toEqual([
        true,
        true,
      ]);
    },
  );

  // The caller may keep only the controller, so the wrapper has to hold the Request while it retries.
  it.each([30_000, 0])(
    "aborts the retry of a Request only it holds, timeout %i",
    async (timeout) => {
      let answer: (status: number) => void = () => {};
      const held = new Promise<number>((resolve) => {
        answer = resolve;
      });
      const { sent } = stubNetwork(401, held);
      const controller = new AbortController();

      const pending = createAuthFetch({ timeout })(
        new Request(URL_, { signal: controller.signal }),
      );
      await vi.waitFor(() => expect(sent).toHaveLength(2));
      await collectUnreferenced();
      controller.abort();

      expect(at(sent, 1).request.signal.aborted).toBe(true);
      answer(200);
      await pending;
    },
  );

  // An `init.signal` replaces the Request's signal, as it does for the platform `fetch`.
  it("prefers init.signal over the Request's signal", async () => {
    const { sent } = stubNetwork();
    const own = new AbortController();
    const override = new AbortController();

    await createAuthFetch()(new Request(URL_, { signal: own.signal }), {
      signal: override.signal,
    });
    own.abort();
    expect(at(sent).request.signal.aborted).toBe(false);
    override.abort();
    expect(at(sent).request.signal.aborted).toBe(true);
  });

  // With no body there is nothing to mislabel, so the default stays.
  it("keeps the JSON content type default on a Request without a body", async () => {
    const { sent } = stubNetwork();

    await createAuthFetch()(new Request(URL_));

    expect(at(sent).request.headers.get("content-type")).toBe(
      "application/json",
    );
  });

  // Configured defaults are the caller's own choice and go out whatever the body is.
  it("sends configured default headers with any body", async () => {
    const { sent } = stubNetwork();

    await createAuthFetch({ defaultHeaders: { "content-type": "text/csv" } })(
      URL_,
      {
        method: "POST",
        body: new Uint8Array([1]),
      },
    );

    expect(at(sent).request.headers.get("content-type")).toBe("text/csv");
  });

  // A Request whose body carries no content type must not be labelled as JSON.
  it("adds no JSON content type to a Request that has an untyped body", async () => {
    const { sent } = stubNetwork();

    await createAuthFetch()(
      new Request(URL_, { method: "POST", body: new Uint8Array([1]) }),
    );

    expect(at(sent).request.headers.get("content-type")).toBeNull();
  });
});

describe("createAuthFetch — an init.body replacing the Request's", () => {
  // The platform never reads the replaced body, so a spent or locked one must not matter.
  it.each([
    ["consumed", async (input: Request) => void (await input.text())],
    ["locked", async (input: Request) => void input.body?.getReader()],
  ])("sends and retries when the Request body is %s", async (_name, spend) => {
    const { sent } = stubNetwork(401);
    const input = new Request(URL_, { method: "POST", body: "old" });
    await spend(input);

    const response = await createAuthFetch()(input, { body: "new" });

    expect(response.status).toBe(200);
    expect(sent.map((entry) => entry.body)).toEqual([
      bytes("new"),
      bytes("new"),
    ]);
  });

  // A `null` body replaces nothing, so the Request's body goes out on both sends.
  it("keeps the Request body when init.body is null", async () => {
    const { sent } = stubNetwork(401);

    await createAuthFetch()(
      new Request(URL_, { method: "POST", body: "old" }),
      { body: null },
    );

    expect(sent.map((entry) => entry.body)).toEqual([
      bytes("old"),
      bytes("old"),
    ]);
  });
});

describe("createAuthFetch — the JSON content type default", () => {
  // The default labels a string body, and a request with no body keeps carrying it.
  it.each([
    ["a string body", '{"a":1}'],
    ["no body", undefined],
  ])("applies to %s", async (_name, body) => {
    const { sent } = stubNetwork();

    await createAuthFetch()(URL_, { method: "POST", body });

    expect(at(sent).request.headers.get("content-type")).toBe(
      "application/json",
    );
  });

  // Bodies that name their own type keep it.
  it.each([
    ["FormData", () => new FormData(), /^multipart\/form-data; boundary=/],
    [
      "URLSearchParams",
      () => new URLSearchParams({ a: "1" }),
      /^application\/x-www-form-urlencoded/,
    ],
    [
      "a typed Blob",
      () => new Blob(["x"], { type: "image/png" }),
      /^image\/png$/,
    ],
  ])("does not override the type of %s", async (_name, body, type) => {
    const { sent } = stubNetwork();

    await createAuthFetch()(URL_, { method: "POST", body: body() });

    expect(at(sent).request.headers.get("content-type")).toMatch(type);
  });
});

describe("createAuthFetch — a streaming init.body", () => {
  // A stream can be read once, so the session is refreshed and the caller gets the 401.
  it("returns the 401 without re-sending", async () => {
    const { sent, refreshes } = stubNetwork(401);
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([7]));
        controller.close();
      },
    });
    const init: RequestInit & { duplex: "half" } = {
      method: "POST",
      body,
      duplex: "half",
    };

    const response = await createAuthFetch()(URL_, init);

    expect(response.status).toBe(401);
    expect(sent.map((entry) => entry.body)).toEqual(["7"]);
    expect(
      sent.map((entry) => entry.request.headers.get("content-type")),
    ).toEqual([null]);
    expect(refreshes).toHaveLength(1);
  });
});
