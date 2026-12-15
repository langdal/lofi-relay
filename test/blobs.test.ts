import { SELF, env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { attach, ip } from "./helpers";

const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
const URL_ = (id: string) => `https://relay.test/blobs/${id}`;

function call(method: string, id: string, token: string | null, body?: Uint8Array, addr = ip(), e: typeof env = env) {
  const req = new Request(URL_(id), {
    method,
    body,
    headers: { "CF-Connecting-IP": addr, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  return e === env ? SELF.fetch(req) : worker.fetch(req, e, {} as ExecutionContext);
}

const bytes = (n: number, fill = 7) => new Uint8Array(n).fill(fill);

describe("blobs", () => {
  it("PUT 204, HEAD 200, GET bytes with a private immutable cache (a shared cache must not keep an authenticated response) and no content-type", async () => {
    const { token } = await attach();
    const id = hex();
    expect((await call("PUT", id, token, new Uint8Array([1, 2, 3]))).status).toBe(204);
    expect((await call("HEAD", id, token)).status).toBe(200);
    const res = await call("GET", id, token);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");
    expect(res.headers.get("content-type")).toBeNull();
    expect([...new Uint8Array(await res.arrayBuffer())]).toEqual([1, 2, 3]);
  });

  it("missing blob is 404 for HEAD and GET", async () => {
    const { token } = await attach();
    expect((await call("HEAD", hex(), token)).status).toBe(404);
    expect((await call("GET", hex(), token)).status).toBe(404);
  });

  it("is write-once: a second PUT is 204 and the bytes are unchanged", async () => {
    const { token } = await attach();
    const id = hex();
    await call("PUT", id, token, new Uint8Array([1]));
    expect((await call("PUT", id, token, new Uint8Array([9, 9]))).status).toBe(204);
    expect([...new Uint8Array(await (await call("GET", id, token)).arrayBuffer())]).toEqual([1]);
  });

  it("refuses uppercase or malformed ids with 400, and no token with 401", async () => {
    const { token } = await attach();
    expect((await call("PUT", hex().toUpperCase().replace(/[0-9]/g, "A"), token, bytes(1))).status).toBe(400);
    expect((await call("GET", "abc", token)).status).toBe(400);
    expect((await call("GET", hex(), null)).status).toBe(401);
    expect((await call("GET", hex(), "not-a-token")).status).toBe(401);
  });

  it("other methods are 404", async () => {
    const { token } = await attach();
    expect((await call("DELETE", hex(), token)).status).toBe(404);
  });

  it("round-trips a 5 MiB blob byte-identical", async () => {
    const { token } = await attach();
    const data = Uint8Array.from({ length: 5 * 1024 * 1024 + 3 }, (_, i) => (i * 31 + (i >> 8)) & 255);
    const id = hex();
    expect((await call("PUT", id, token, data)).status).toBe(204);
    const got = new Uint8Array(await (await call("GET", id, token)).arrayBuffer());
    expect(got.byteLength).toBe(data.byteLength);
    expect(got.every((b, i) => b === data[i])).toBe(true);
  });

  it("a body over 28 MiB is 413 empty", async () => {
    const { token } = await attach();
    const res = await call("PUT", hex(), token, bytes(28 * 1024 * 1024 + 1));
    expect(res.status).toBe(413);
    expect(await res.text()).toBe("");
  });

  it("enforces the household quota with the exact refusal", async () => {
    const small = { ...env, QUOTA_BYTES: "1000" } as typeof env;
    const { token } = await attach();
    expect((await call("PUT", hex(), token, bytes(600), ip(), small)).status).toBe(204);
    const res = await call("PUT", hex(), token, bytes(500), ip(), small);
    expect(res.status).toBe(413);
    expect(res.headers.get("content-type")).toBe("application/json");
    // Was 400 of 1000: photos and shares now stop at 95% (950), the rest is kept for records.
    expect(res.headers.get("x-cellar-quota-bytes")).toBe("350");
    expect(await res.text()).toBe('{"error":"quota_exceeded","usedBytes":600,"maxBytes":950}');
  });

  it("counts an existing hash against the quota, and another household has its own", async () => {
    const small = { ...env, QUOTA_BYTES: "1000" } as typeof env;
    const a = await attach();
    const b = await attach();
    const id = hex();
    await call("PUT", id, a.token, bytes(600), ip(), small);
    expect((await call("PUT", id, a.token, bytes(600), ip(), small)).status).toBe(413);
    expect((await call("PUT", hex(), b.token, bytes(900), ip(), small)).status).toBe(204);
  });

  it("the 601st blob request from one IP in a minute is 429", async () => {
    const { token } = await attach();
    const addr = ip();
    const reg: any = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    // Frozen registry clock: the bucket cannot refill however slow the runner is.
    const frozen = Date.now();
    await (runInDurableObject as any)(reg, ((i: any) => void (i.now = () => frozen)) as any);
    try {
      for (let i = 0; i < 600; i++) expect((await reg.limit(`${addr}:/blobs`, 600, 60_000, 1)).ok).toBe(true);
      const res = await call("HEAD", hex(), token, undefined, addr);
      expect(res.status).toBe(429);
      expect(res.headers.get("retry-after")).not.toBeNull();
      // The bucket comes before the token: a wrong (well-formed) one is 429 too, not 401.
      const wrong = "w".repeat(43);
      expect((await call("HEAD", hex(), wrong, undefined, addr)).status).toBe(429);
      expect((await call("PUT", hex(), wrong, new Uint8Array([1]), addr)).status).toBe(429);
      // No token, or one of a shape this relay never issues, is 401 before the bucket: it costs no
      // Durable Object call (it was 429 when the shape was not checked first).
      expect((await call("HEAD", hex(), null, undefined, addr)).status).toBe(401);
      expect((await call("PUT", hex(), "not-a-token", new Uint8Array([1]), addr)).status).toBe(401);
    } finally {
      await (runInDurableObject as any)(reg, (i: any) => void (i.now = () => Date.now()));
    }
  }, 30_000);
});
