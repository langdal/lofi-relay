import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/env";
import { attach, ip } from "./helpers";

/**
 * Durable Object fan-out, measured from outside: every method called on any stub the Worker gets
 * from `env` is recorded. Independent of the implementation's own call tally, so it can check it.
 */
function recording(base: Env): { env: Env; calls: string[] } {
  const calls: string[] = [];
  const stub = (s: object, ns: string) =>
    new Proxy(s, {
      get(t, p) {
        const v = Reflect.get(t, p);
        if (p === "then" || typeof v !== "function") return v;
        return (...args: unknown[]) => {
          calls.push(`${ns}.${String(p)}`);
          // Not `v.apply(...)`: on an RPC stub, `apply` is itself a remote method name.
          return (t as Record<string | symbol, (...a: unknown[]) => unknown>)[p]!(...args);
        };
      },
    });
  const namespace = <N extends object>(n: N, name: string): N =>
    new Proxy(n, {
      get(t, p) {
        const v = Reflect.get(t, p);
        if (p === "get") return (...a: unknown[]) => stub((t as unknown as { get: (...x: unknown[]) => object }).get(...a), name);
        return typeof v === "function" ? v.bind(t) : v;
      },
    });
  return {
    env: { ...base, REGISTRY: namespace(base.REGISTRY, "Registry"), HOUSEHOLD: namespace(base.HOUSEHOLD, "Household"), SHARE: namespace(base.SHARE, "Share") },
    calls,
  };
}

const rid = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hex = async (b: Uint8Array) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].map((x) => x.toString(16).padStart(2, "0")).join("");
const reg = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));
const requestsToday = async () => (await reg().usageToday()).requests;

async function measure(path: string, init: RequestInit & { headers?: Record<string, string> }, token: string) {
  const r = recording(env);
  const before = await requestsToday();
  const res = await worker.fetch(
    new Request(`https://relay.test${path}`, { ...init, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...init.headers } }),
    r.env,
    {} as ExecutionContext,
  );
  const counted = (await requestsToday()) - before;
  return { res, calls: r.calls, counted };
}

describe("Durable Object fan-out per request", () => {
  it("record GET, record PUT, blob PUT and /me make few calls, and the usage estimate counts each one", async () => {
    const { token } = await attach();
    const id = rid();
    const create = await measure(`/crypt/records/${id}`, { method: "PUT", body: new Uint8Array([1, 2, 3]) }, token);
    expect(create.res.status).toBe(200);

    const get = await measure(`/crypt/records/${id}`, { method: "GET" }, token);
    expect(get.res.status).toBe(200);
    const update = await measure(`/crypt/records/${id}`, { method: "PUT", body: new Uint8Array([4]), headers: { "If-Match": "1" } }, token);
    expect(update.res.status).toBe(200);
    const blob = new Uint8Array([7, 7, 7]);
    const blobPut = await measure(`/blobs/${await hex(blob)}`, { method: "PUT", body: blob }, token);
    expect(blobPut.res.status).toBe(204);
    const me = await measure("/me", { method: "GET" }, token);
    expect(me.res.status).toBe(200);

    const bell = recording(env);
    const before = await requestsToday();
    const up = await worker.fetch(
      new Request("https://relay.test/crypt/ws", { headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": `prepper.token.${token}`, "CF-Connecting-IP": ip() } }),
      bell.env,
      {} as ExecutionContext,
    );
    expect(up.status).toBe(101);
    up.webSocket!.accept();
    up.webSocket!.close();
    expect(bell.calls).toEqual(["Registry.access", "Household.fetch"]);
    expect((await requestsToday()) - before).toBe(2);

    // Before the merge: 3, 6, 6 and 3 calls (bell 4), each request counted as 1.
    expect(get.calls).toEqual(["Registry.access", "Household.getRecord"]);
    expect(update.calls).toEqual(["Registry.access", "Household.putRecord", "Registry.count"]);
    expect(blobPut.calls).toEqual(["Registry.access", "Household.putBlob", "Registry.count"]);
    expect(me.calls).toEqual(["Registry.access"]);
    for (const m of [get, update, blobPut, me]) expect(m.counted).toBe(m.calls.length);
  });
});

describe("malformed tokens never reach a Durable Object", () => {
  // Every token this relay issues is 32 random bytes as 43 base64url characters (crypto.ts randomToken).
  const malformed = ["nope", "x".repeat(42), "x".repeat(44), `${"x".repeat(42)}=`, `${"x".repeat(42)}.`];
  const hex64 = "a".repeat(64);
  const routes: [string, string, Record<string, string>?][] = [
    ["GET", "/me"],
    ["GET", "/devices"],
    ["POST", "/invite"],
    ["POST", "/revoke"],
    ["POST", "/leave"],
    ["POST", "/teardown"],
    ["GET", "/capabilities"],
    ["PUT", "/recovery/verifier"],
    ["GET", "/crypt/records"],
    ["GET", `/crypt/records/${"r".repeat(43)}`],
    ["PUT", `/crypt/records/${"r".repeat(43)}`],
    ["HEAD", `/blobs/${hex64}`],
    ["PUT", `/blobs/${hex64}`],
    ["POST", "/shares"],
    ["PUT", `/shares/${"s".repeat(32)}`],
  ];

  it("a malformed bearer token is 401 with no Registry call", async () => {
    for (const bad of malformed) {
      for (const [method, path] of routes) {
        const r = recording(env);
        const res = await worker.fetch(
          new Request(`https://relay.test${path}`, { method, headers: { Authorization: `Bearer ${bad}`, "CF-Connecting-IP": ip() } }),
          r.env,
          {} as ExecutionContext,
        );
        expect(res.status, `${method} ${path} with ${bad}`).toBe(401);
        expect(r.calls, `${method} ${path}`).toEqual([]);
      }
    }
  });

  it("a malformed token in the bell subprotocol is 401 with no Registry call", async () => {
    for (const bad of malformed) {
      const r = recording(env);
      const res = await worker.fetch(
        new Request("https://relay.test/crypt/ws", { headers: { Upgrade: "websocket", "Sec-WebSocket-Protocol": `prepper.token.${bad}`, "CF-Connecting-IP": ip() } }),
        r.env,
        {} as ExecutionContext,
      );
      expect(res.status).toBe(401);
      expect(r.calls).toEqual([]);
    }
  });

  it("a malformed record, blob or share id is refused with no Registry call", async () => {
    const { token } = await attach();
    for (const [method, path, status] of [
      ["GET", "/crypt/records/abc", 400],
      ["PUT", "/crypt/records/abc", 400],
      ["GET", "/blobs/abc", 400],
      ["PUT", `/blobs/${"A".repeat(64)}`, 400],
      ["PUT", "/shares/short", 404],
      ["GET", "/shares/short", 404],
      ["POST", "/shares/short/ack", 204],
    ] as const) {
      const r = recording(env);
      const res = await worker.fetch(
        new Request(`https://relay.test${path}`, { method, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip() } }),
        r.env,
        {} as ExecutionContext,
      );
      expect(res.status, `${method} ${path}`).toBe(status);
      expect(r.calls, `${method} ${path}`).toEqual([]);
    }
  });
});
