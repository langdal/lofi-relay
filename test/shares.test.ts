import { SELF, env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { quotaBytes, shareTtlMs } from "../src/quota";
import { attach, ip } from "./helpers";

const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");

function call(method: string, path: string, token: string | null, body?: Uint8Array, e: typeof env = env, addr = ip()) {
  const req = new Request(`https://relay.test${path}`, {
    method,
    body,
    headers: { "CF-Connecting-IP": addr, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  return e === env ? SELF.fetch(req) : worker.fetch(req, e, {} as ExecutionContext);
}

async function create(token: string, e: typeof env = env): Promise<string> {
  const res = await call("POST", "/shares", token, undefined, e);
  expect(res.status).toBe(201);
  return ((await res.json()) as { id: string }).id;
}

const bytes = (n: number, fill = 7) => new Uint8Array(n).fill(fill);
const text = async (r: Response) => [...new Uint8Array(await r.arrayBuffer())];

describe("shares", () => {
  it("full lifecycle: create, upload, public read, ack, gone", async () => {
    const { token } = await attach();
    const id = await create(token);
    expect(id).toMatch(/^[A-Za-z0-9_-]{32}$/);
    const h = hex();
    expect((await call("PUT", `/shares/${id}`, token, new Uint8Array([1, 2, 3]))).status).toBe(204);
    expect((await call("PUT", `/shares/${id}/blobs/${h}`, token, new Uint8Array([9, 8]))).status).toBe(204);
    const p = await call("GET", `/shares/${id}`, null);
    expect(p.status).toBe(200);
    expect(p.headers.get("content-type")).toBe("application/octet-stream");
    expect(await text(p)).toEqual([1, 2, 3]);
    expect(await text(await call("GET", `/shares/${id}/blobs/${h}`, null))).toEqual([9, 8]);
    expect((await call("GET", `/shares/${id}`, null)).status).toBe(200); // idempotent
    expect((await call("POST", `/shares/${id}/ack`, null)).status).toBe(204);
    expect((await call("GET", `/shares/${id}`, null)).status).toBe(404);
    expect((await call("GET", `/shares/${id}/blobs/${h}`, null)).status).toBe(404);
    expect((await call("POST", `/shares/${id}/ack`, null)).status).toBe(204);
  });

  it("is 404 before a payload exists, and for unknown, malformed and missing blobs", async () => {
    const { token } = await attach();
    const id = await create(token);
    expect((await call("GET", `/shares/${id}`, null)).status).toBe(404);
    expect((await call("GET", `/shares/${"a".repeat(32)}`, null)).status).toBe(404);
    expect((await call("GET", "/shares/short", null)).status).toBe(404);
    expect((await call("GET", `/shares/${id}/blobs/${hex()}`, null)).status).toBe(404);
    expect((await call("GET", `/shares/${id}/foo`, null)).status).toBe(404);
  });

  it("needs a token to create or upload; another household's token gets 404", async () => {
    const a = await attach();
    const b = await attach();
    expect((await call("POST", "/shares", null)).status).toBe(401);
    const id = await create(a.token);
    expect((await call("PUT", `/shares/${id}`, null, bytes(3))).status).toBe(401);
    expect((await call("PUT", `/shares/${id}`, b.token, bytes(3))).status).toBe(404);
    expect((await call("PUT", `/shares/${"b".repeat(32)}`, a.token, bytes(3))).status).toBe(404);
    expect((await call("GET", `/shares/${id}`, null)).status).toBe(404);
  });

  it("ack of a bogus id is 204", async () => {
    expect((await call("POST", "/shares/nope/ack", null)).status).toBe(204);
    expect((await call("POST", `/shares/${"c".repeat(40)}/ack`, null)).status).toBe(204);
  });

  // Was "PUT quirks: other sections are a payload upload": any trailing shape reached a handler (a PUT
  // to /shares/:id/foo overwrote the payload, a GET with extra segments served the blob). Only the
  // three documented shapes are routes now; a malformed (non-empty) blob name on PUT is still 400.
  it("only /shares/:id, /shares/:id/ack and /shares/:id/blobs/:hash are routes; every other shape is 404", async () => {
    const { token } = await attach();
    const id = await create(token);
    const h = hex();
    expect((await call("PUT", `/shares/${id}`, token, new Uint8Array([4]))).status).toBe(204);
    expect((await call("PUT", `/shares/${id}/blobs/${h}`, token, new Uint8Array([6]))).status).toBe(204);
    expect((await call("PUT", `/shares/${id}/whatever`, token, new Uint8Array([5]))).status).toBe(404);
    expect((await call("PUT", `/shares/${id}/blobs`, token, new Uint8Array([5]))).status).toBe(404);
    expect((await call("PUT", `/shares/${id}/blobs/`, token, new Uint8Array([5]))).status).toBe(404);
    expect((await call("PUT", `/shares/${id}/blobs/${h}/extra`, token, new Uint8Array([5]))).status).toBe(404);
    expect((await call("PUT", "/shares/", token, new Uint8Array([5]))).status).toBe(404);
    expect(await text(await call("GET", `/shares/${id}`, null))).toEqual([4]);
    expect((await call("GET", `/shares/${id}/blobs/${h}/extra`, null)).status).toBe(404);
    expect((await call("GET", `/shares/${id}/`, null)).status).toBe(404);
    expect((await call("POST", `/shares/${id}/ack/extra`, null)).status).toBe(404);
    expect((await call("POST", `/shares/${id}/blobs/${h}`, null)).status).toBe(404);
    expect(await text(await call("GET", `/shares/${id}/blobs/${h}`, null))).toEqual([6]);
    expect((await call("PUT", `/shares/${id}/blobs/nothex`, token, bytes(1))).status).toBe(400);
    const small = { ...env, QUOTA_BYTES: "10" } as typeof env;
    expect((await call("PUT", `/shares/${id}/blobs/nothex`, token, bytes(50), small)).status).toBe(413); // the quota comes first
  });

  it("round-trips a 3 MiB payload through chunking", async () => {
    const { token } = await attach();
    const id = await create(token);
    const big = Uint8Array.from({ length: 3 * 1024 * 1024 }, (_, i) => (i * 31 + (i >> 8)) & 255);
    expect((await call("PUT", `/shares/${id}`, token, big)).status).toBe(204);
    const got = new Uint8Array(await (await call("GET", `/shares/${id}`, null)).arrayBuffer());
    expect(got.byteLength).toBe(big.byteLength);
    expect(got.every((b, i) => b === big[i])).toBe(true);
  });

  it("expiry: the alarm wipes the share and the registry row", async () => {
    const { token, space } = await attach();
    const id = await create(token);
    await call("PUT", `/shares/${id}`, token, bytes(5));
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    expect(await reg.sharesOf(space)).toEqual([id]);
    expect(await runDurableObjectAlarm(env.SHARE.get(env.SHARE.idFromName(id)))).toBe(true);
    expect((await call("GET", `/shares/${id}`, null)).status).toBe(404);
    expect(await reg.sharesOf(space)).toEqual([]);
    expect(await reg.shareOwner(id)).toBeNull();
    expect(await reg.shareBytes(space)).toBe(0);
  });

  it("SHARE_TTL_MS sets the alarm", async () => {
    const { token } = await attach();
    const short = { ...env, SHARE_TTL_MS: "1" } as typeof env;
    const id = await create(token, short);
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    // The 1 ms alarm fires by itself; wait for it to drop the row.
    for (let i = 0; i < 100 && (await reg.shareOwner(id)) !== null; i++) await new Promise((r) => setTimeout(r, 20));
    expect(await reg.shareOwner(id)).toBeNull();
  });

  it("share bytes count against the quota, and ack gives them back", async () => {
    const small = { ...env, QUOTA_BYTES: "1000" } as typeof env;
    const { token } = await attach();
    const id = await create(token, small);
    expect((await call("PUT", `/shares/${id}`, token, bytes(600), small)).status).toBe(204);
    const res = await call("PUT", `/shares/${id}/blobs/${hex()}`, token, bytes(500), small);
    expect(res.status).toBe(413);
    // Was 400 of 1000: photos and shares now stop at 95% (950), the rest is kept for records.
    expect(res.headers.get("x-cellar-quota-bytes")).toBe("350");
    expect(await res.text()).toBe('{"error":"quota_exceeded","usedBytes":600,"maxBytes":950}');
    await call("POST", `/shares/${id}/ack`, null);
    const id2 = await create(token, small);
    expect((await call("PUT", `/shares/${id2}`, token, bytes(900), small)).status).toBe(204);
  });

  it("parallel share PUTs cannot race past the quota: 8 × 900 bytes at 1000 store at most one", async () => {
    const small = { ...env, QUOTA_BYTES: "1000" } as typeof env;
    const { token, space } = await attach();
    const id = await create(token, small);
    const statuses = await Promise.all(
      Array.from({ length: 8 }, (_, i) => call("PUT", i === 0 ? `/shares/${id}` : `/shares/${id}/blobs/${hex()}`, token, bytes(900), small).then((r) => r.status)),
    );
    expect(statuses.filter((s) => s === 204).length).toBeLessThanOrEqual(1);
    expect(statuses.every((s) => s === 204 || s === 413)).toBe(true);
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    expect(await reg.shareBytes(space)).toBeLessThanOrEqual(1000);
  });

  it("reserveShareBytes checks and records in one step; releaseShareBytes gives the bytes back", async () => {
    const { token, space } = await attach();
    const id = await create(token);
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    expect(await reg.reserveShareBytes(space, id, 600, 1000, 100)).toEqual({ ok: true });
    expect(await reg.reserveShareBytes(space, id, 301, 1000, 100)).toEqual({ ok: false, used: 700 });
    expect(await reg.shareBytes(space)).toBe(600);
    await reg.releaseShareBytes(id, 600);
    expect(await reg.shareBytes(space)).toBe(0);
    expect(await reg.reserveShareBytes(space, id, 900, 1000, 100)).toEqual({ ok: true });
  });

  it("share routes answer CORS like the rest", async () => {
    const res = await SELF.fetch("https://relay.test/shares/nope", { headers: { Origin: "https://app.test" } });
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.test");
  });
});

/** `ns` with `method` on every stub replaced by `wrap(real, ...args)`. */
function intercept<N extends object>(ns: N, method: string, wrap: (real: (...a: unknown[]) => Promise<unknown>, ...args: unknown[]) => Promise<unknown>): N {
  return new Proxy(ns, {
    get(t, p) {
      const v = Reflect.get(t, p);
      if (p !== "get") return typeof v === "function" ? v.bind(t) : v;
      return (...a: unknown[]) => {
        const stub = (t as unknown as { get: (...x: unknown[]) => Record<string, (...x: unknown[]) => Promise<unknown>> }).get(...a);
        return new Proxy(stub, {
          get(st, q) {
            if (q === method) return (...args: unknown[]) => wrap((...x: unknown[]) => st[method]!(...x), ...args);
            return Reflect.get(st, q);
          },
        });
      };
    },
  });
}

/** Everything a Share object holds: its meta rows and every stored chunk. */
const shareContents = (id: string) =>
  runInDurableObject(env.SHARE.get(env.SHARE.idFromName(id)), (_i, state) => ({
    meta: state.storage.sql.exec("SELECT k FROM meta").toArray().length,
    payload: state.storage.sql.exec("SELECT 1 FROM payload_chunks").toArray().length,
    blobs: state.storage.sql.exec("SELECT 1 FROM blob_chunks").toArray().length,
  }));

describe("a share write racing its ack", () => {
  const reg = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  const ack = (id: string) => call("POST", `/shares/${id}/ack`, null);

  it("reserveShareBytes on an acked share is not ok, and records nothing", async () => {
    const { token, space } = await attach();
    const id = await create(token);
    expect((await ack(id)).status).toBe(204);
    expect((await reg().reserveShareBytes(space, id, 10, 1000, 0)).ok).toBe(false);
    expect(await reg().shareBytes(space)).toBe(0);
  });

  it("a wiped Share refuses a payload or blob write and stores nothing", async () => {
    const { token } = await attach();
    const id = await create(token);
    expect((await ack(id)).status).toBe(204);
    const share = env.SHARE.get(env.SHARE.idFromName(id));
    expect(await share.putPayload(new Uint8Array([1]))).toBe(false);
    expect(await share.putBlob(hex(), new Uint8Array([2]))).toBe(false);
    expect(await shareContents(id)).toEqual({ meta: 0, payload: 0, blobs: 0 });
  });

  for (const [when, ns, method] of [
    ["after the owner check", "HOUSEHOLD", "storedBytes"],
    ["after the reservation", "REGISTRY", "reserveShareBytes"],
  ] as const) {
    it(`an ack landing ${when} makes the PUT 404 and leaves nothing behind`, async () => {
      const { token, space } = await attach();
      for (const suffix of ["", `/blobs/${hex()}`]) {
        const id = await create(token);
        const racing = {
          ...env,
          [ns]: intercept(env[ns], method, async (real, ...args) => {
            const r = await real(...args);
            await ack(id);
            return r;
          }),
        } as typeof env;
        const res = await call("PUT", `/shares/${id}${suffix}`, token, bytes(5), racing);
        expect(res.status, suffix).toBe(404);
        expect(await shareContents(id), suffix).toEqual({ meta: 0, payload: 0, blobs: 0 });
        expect(await reg().shareBytes(space)).toBe(0);
      }
    });
  }
});

describe("numeric vars", () => {
  it("treat empty and whitespace-only as unset", () => {
    expect(quotaBytes({ QUOTA_BYTES: "" } as typeof env)).toBe(524_288_000);
    expect(quotaBytes({ QUOTA_BYTES: "  " } as typeof env)).toBe(524_288_000);
    expect(quotaBytes({ QUOTA_BYTES: "0" } as typeof env)).toBe(0);
    expect(shareTtlMs({ SHARE_TTL_MS: " " } as typeof env)).toBe(7 * 24 * 3600_000);
    expect(shareTtlMs({ SHARE_TTL_MS: "5" } as typeof env)).toBe(5);
  });
});
