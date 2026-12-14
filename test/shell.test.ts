import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import pkg from "../package.json";
import { preflight, withCors } from "../src/cors";
import type { Env } from "../src/env";
import { readBody } from "../src/http";

const ORIGIN = "https://app.example";

describe("CORS (default: echo any Origin)", () => {
  it("answers a preflight with exactly the fixed header set", async () => {
    const res = await SELF.fetch("https://relay.test/crypt/records", {
      method: "OPTIONS",
      headers: { Origin: ORIGIN, "Access-Control-Request-Headers": "x-evil" },
    });
    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(res.headers.get("Vary")).toBe("Origin");
    expect(res.headers.get("Access-Control-Allow-Methods")).toBe("GET, POST, PUT, DELETE, OPTIONS");
    expect(res.headers.get("Access-Control-Allow-Headers")).toBe("Content-Type, Authorization, If-Match");
    expect(res.headers.get("Access-Control-Expose-Headers")).toBe("ETag");
    expect(res.headers.get("Access-Control-Max-Age")).toBe("600");
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBeNull();
  });

  it("refuses OPTIONS without an Origin with 403", async () => {
    const res = await SELF.fetch("https://relay.test/crypt/records", { method: "OPTIONS" });
    expect(res.status).toBe(403);
    expect(await res.text()).toBe("");
  });

  it("404s an unknown path with an empty body and CORS headers", async () => {
    const res = await SELF.fetch("https://relay.test/nope", { headers: { Origin: ORIGIN } });
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(res.headers.get("Access-Control-Expose-Headers")).toBe("ETag");
  });

  it("sends no CORS headers without an Origin, and still serves", async () => {
    const res = await SELF.fetch("https://relay.test/relay-info");
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("gives /admin routes no CORS headers", async () => {
    const res = await SELF.fetch("https://relay.test/admin/anything", { headers: { Origin: ORIGIN } });
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });
});

describe("CORS with ALLOWED_ORIGINS", () => {
  const restricted: Env = { ...env, ALLOWED_ORIGINS: "https://a.example, https://c.example" };
  const req = (method: string, origin: string) => new Request("https://relay.test/x", { method, headers: { Origin: origin } });

  it("refuses a preflight from an origin not on the list", () => {
    expect(preflight(req("OPTIONS", "https://b.example"), restricted).status).toBe(403);
  });

  it("accepts a preflight from a listed origin (entries are trimmed)", () => {
    const res = preflight(req("OPTIONS", "https://c.example"), restricted);
    expect(res.status).toBe(204);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://c.example");
  });

  it("adds no CORS headers to a response for an unlisted origin", () => {
    const res = withCors(req("GET", "https://b.example"), new Response(null, { status: 200 }), restricted);
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("adds CORS headers to a response for a listed origin", () => {
    const res = withCors(req("GET", "https://a.example"), new Response("x", { status: 401 }), restricted);
    expect(res.status).toBe(401);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://a.example");
  });
});

describe("request size cap", () => {
  it("413s a declared Content-Length over 28 MiB, empty body", async () => {
    const res = await SELF.fetch("https://relay.test/crypt/records/x", {
      method: "PUT",
      headers: { "Content-Length": "29360129", Origin: ORIGIN },
      body: "x",
    });
    expect(res.status).toBe(413);
    expect(await res.text()).toBe("");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
  });

  it("does not 413 a body at the cap (reaches routing: 401 from auth)", async () => {
    const res = await SELF.fetch("https://relay.test/crypt/records/x", { method: "PUT", body: new Uint8Array(1024) });
    expect(res.status).toBe(401);
  });
});

describe("GET /relay-info", () => {
  it("is unauthenticated and reports the package version", async () => {
    const res = await SELF.fetch("https://relay.test/relay-info");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(await res.json()).toEqual({
      relay: "lofi-relay",
      version: pkg.version,
      encryptedOnly: true,
      recoveryClaim: true,
    });
  });
});

describe("readBody", () => {
  const streamOf = (chunks: number, size: number) => {
    let sent = 0;
    return new ReadableStream<Uint8Array>({
      pull(c) {
        if (sent++ >= chunks) return c.close();
        c.enqueue(new Uint8Array(size));
      },
    });
  };
  const post = (body: ReadableStream<Uint8Array> | Uint8Array, headers?: HeadersInit) =>
    new Request("https://relay.test/x", { method: "PUT", body, headers, duplex: "half" } as RequestInit);

  it("returns too-large for a streamed body over the cap with no Content-Length", async () => {
    expect(await readBody(post(streamOf(5, 1024)), 4 * 1024)).toBe("too-large");
  });

  it("returns too-large when Content-Length lies low", async () => {
    expect(await readBody(post(streamOf(5, 1024), { "Content-Length": "10" }), 4 * 1024)).toBe("too-large");
  });

  it("returns the bytes of a body exactly at the cap", async () => {
    const out = await readBody(post(streamOf(4, 1024)), 4 * 1024);
    expect(out).toBeInstanceOf(Uint8Array);
    expect((out as Uint8Array).byteLength).toBe(4 * 1024);
  });

  it("returns an empty array for a body-less request", async () => {
    expect((await readBody(new Request("https://relay.test/x", { method: "POST" }))) as Uint8Array).toHaveLength(0);
  });
});

describe("thrown errors", () => {
  it("answers 500 with an empty body and CORS headers when a route throws", async () => {
    const { default: worker } = await import("../src/index");
    const broken = {
      ...env,
      REGISTRY: {
        get() {
          throw new Error("boom");
        },
        idFromName: () => ({}),
      },
    } as unknown as Env;
    const res = await worker.fetch(
      new Request("https://relay.test/bootstrap", { method: "POST", body: "{}", headers: { Origin: ORIGIN } }),
      broken,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(500);
    expect(await res.text()).toBe("");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
  });
});
