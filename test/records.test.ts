import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { attach, ip } from "./helpers";

const id = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const url = (p: string) => `https://relay.test/crypt/records${p}`;
const put = (p: string, token: string, body: BodyInit | null, ifMatch?: string) =>
  SELF.fetch(url(p), {
    method: "PUT",
    body,
    headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...(ifMatch === undefined ? {} : { "If-Match": ifMatch }) },
  });
const get = (p: string, token?: string) =>
  SELF.fetch(url(p), { headers: { "CF-Connecting-IP": ip(), ...(token ? { Authorization: `Bearer ${token}` } : {}) } });
const bytes = (...v: number[]) => new Uint8Array(v);

describe("records", () => {
  it("creates, reads back, and compare-and-swaps", async () => {
    const { token } = await attach();
    const r = id();
    let res = await put(`/${r}`, token, bytes(1, 2, 3));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ version: 1 });

    res = await get(`/${r}`, token);
    expect(res.status).toBe(200);
    expect(res.headers.get("etag")).toBe("1");
    expect(res.headers.get("content-type")).toBe("application/octet-stream");
    expect(res.headers.get("cache-control")).toBe("no-store, no-transform");
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(bytes(1, 2, 3));

    res = await put(`/${r}`, token, bytes(9));
    expect(res.status).toBe(412);
    expect(await res.json()).toEqual({ version: 1 });

    res = await put(`/${r}`, token, bytes(4, 5), "1");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ version: 2 });

    res = await put(`/${r}`, token, bytes(6), "1");
    expect(res.status).toBe(412);
    expect(await res.json()).toEqual({ version: 2 });

    res = await put(`/${r}`, token, bytes(6), '"2"');
    expect(res.status).toBe(400);
    expect(res.headers.get("content-type")).toBeNull();

    const fresh = id();
    res = await put(`/${fresh}`, token, bytes(1), "0");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ version: 1 });

    res = await put(`/${id()}`, token, bytes(1), "5");
    expect(res.status).toBe(412);
    expect(await res.json()).toEqual({ version: 0 });
  });

  it("accepts an empty record body", async () => {
    const { token } = await attach();
    const r = id();
    expect((await put(`/${r}`, token, null)).status).toBe(200);
    const res = await get(`/${r}`, token);
    expect(res.status).toBe(200);
    expect((await res.arrayBuffer()).byteLength).toBe(0);
  });

  it("lists records", async () => {
    const { token } = await attach();
    let res = await get("", token);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ records: [] });
    const r = id();
    await put(`/${r}`, token, bytes(1));
    await put(`/${r}`, token, bytes(2), "1");
    res = await get("", token);
    expect(await res.json()).toEqual({ records: [{ id: r, version: 2 }] });
  });

  it("refuses bad ids, missing tokens, and missing records", async () => {
    const { token } = await attach();
    expect((await get("/abc", token)).status).toBe(400);
    expect((await put("/abc", token, bytes(1))).status).toBe(400);
    expect((await get("/", token)).status).toBe(400);
    expect((await get(`/${id()}/x`, token)).status).toBe(400);
    expect((await get(`/${id()}`, token)).status).toBe(404);
    expect((await get("")).status).toBe(401);
    expect((await get(`/${id()}`)).status).toBe(401);
    expect((await get("", "nope")).status).toBe(401);
  });

  it("serialises concurrent PUTs with the same If-Match: one wins, one 412s with the new version", async () => {
    const { token } = await attach();
    const r = id();
    await put(`/${r}`, token, bytes(1));
    await put(`/${r}`, token, bytes(2), "1");
    const rs = await Promise.all([put(`/${r}`, token, bytes(3), "2"), put(`/${r}`, token, bytes(4), "2")]);
    expect(rs.map((x) => x.status).sort()).toEqual([200, 412]);
    for (const x of rs) expect(await x.json()).toEqual({ version: 3 });
  });

  it("round-trips a 3 MiB record byte-identical", async () => {
    const { token } = await attach();
    const body = new Uint8Array(3 * 1024 * 1024);
    for (let i = 0; i < body.length; i += 65536) crypto.getRandomValues(body.subarray(i, i + 65536));
    const r = id();
    expect((await put(`/${r}`, token, body)).status).toBe(200);
    const back = new Uint8Array(await (await get(`/${r}`, token)).arrayBuffer());
    expect(Buffer.from(back).equals(Buffer.from(body))).toBe(true);
  });

  it("413s an oversized body, empty", async () => {
    const { token } = await attach();
    const res = await put(`/${id()}`, token, new Uint8Array(28 * 1024 * 1024 + 1));
    expect(res.status).toBe(413);
    expect(await res.text()).toBe("");
  });

  it("isolates households", async () => {
    const a = await attach();
    const b = await attach();
    const r = id();
    await put(`/${r}`, a.token, bytes(7));
    expect((await get(`/${r}`, b.token)).status).toBe(404);
    expect(await (await get("", b.token)).json()).toEqual({ records: [] });
  });

  it("a household's launch burst from one IP is not refused: 150 record reads all answer, none 401", async () => {
    // One launch of a 31-wine cellar is ~35 /crypt requests, and a family's phones share an address.
    // The old 60/min authenticate bucket answered the 61st with 401.
    const { token } = await attach();
    const addr = ip();
    const statuses = new Set<number>();
    for (let i = 0; i < 150; i++) {
      const res = await SELF.fetch(url(`/${id()}`), { headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": addr } });
      statuses.add(res.status);
    }
    expect([...statuses]).toEqual([404]);
  }, 30_000);

  it("the 601st /crypt request from one IP in a minute is 429 with Retry-After, never 401", async () => {
    const { token } = await attach();
    const addr = ip();
    const reg: any = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    // Frozen registry clock: the bucket cannot refill however slow the runner is.
    const frozen = Date.now();
    await (runInDurableObject as any)(reg, ((i: any) => void (i.now = () => frozen)) as any);
    try {
      for (let i = 0; i < 600; i++) expect((await reg.limit(`${addr}:/crypt`, 600, 60_000, 1)).ok).toBe(true);
      const headers = { Authorization: `Bearer ${token}`, "CF-Connecting-IP": addr };
      const res = await SELF.fetch(url(""), { headers });
      expect(res.status).toBe(429);
      expect(res.headers.get("retry-after")).not.toBeNull();
      expect((await SELF.fetch(url(`/${id()}`), { method: "PUT", body: bytes(1), headers })).status).toBe(429);
      // The bucket comes before the token: a wrong (well-formed) one is 429 too, not 401.
      expect((await SELF.fetch(url(""), { headers: { ...headers, Authorization: `Bearer ${"w".repeat(43)}` } })).status).toBe(429);
      // A token of a shape this relay never issues is 401 before the bucket (it was 429): no Durable Object call.
      expect((await SELF.fetch(url(""), { headers: { ...headers, Authorization: "Bearer nope" } })).status).toBe(401);
    } finally {
      await (runInDurableObject as any)(reg, (i: any) => void (i.now = () => Date.now()));
    }
  }, 30_000);

  describe("quota", () => {
    const small = { ...env, QUOTA_BYTES: "1000" } as typeof env;
    const send = (method: string, path: string, token: string, body?: Uint8Array, extra: Record<string, string> = {}) =>
      worker.fetch(
        new Request(`https://relay.test${path}`, { method, body, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...extra } }),
        small,
        {} as ExecutionContext,
      );
    const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");

    it("a record PUT over the household quota is 413 with the quota refusal, and writes nothing", async () => {
      const { token } = await attach();
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(600))).status).toBe(200);
      const r = id();
      const res = await send("PUT", `/crypt/records/${r}`, token, new Uint8Array(500));
      expect(res.status).toBe(413);
      expect(res.headers.get("x-cellar-quota-bytes")).toBe("400");
      expect(await res.text()).toBe('{"error":"quota_exceeded","usedBytes":600,"maxBytes":1000}');
      expect((await get(`/${r}`, token)).status).toBe(404);
    });

    it("overwriting a record counts only the difference: same size at the limit is 200, one byte more is 413", async () => {
      const { token } = await attach();
      const r = id();
      expect((await send("PUT", `/crypt/records/${r}`, token, new Uint8Array(1000))).status).toBe(200);
      expect((await send("PUT", `/crypt/records/${r}`, token, new Uint8Array(1000), { "If-Match": "1" })).status).toBe(200);
      expect((await send("PUT", `/crypt/records/${r}`, token, new Uint8Array(1001), { "If-Match": "2" })).status).toBe(413);
      expect((await send("PUT", `/crypt/records/${r}`, token, new Uint8Array(10), { "If-Match": "2" })).status).toBe(200);
    });

    it("record bytes and blob bytes are limited together", async () => {
      const { token } = await attach();
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(600))).status).toBe(200);
      const over = await send("PUT", `/blobs/${hex()}`, token, new Uint8Array(500));
      expect(over.status).toBe(413);
      expect((await send("PUT", `/blobs/${hex()}`, token, new Uint8Array(300))).status).toBe(204);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(101))).status).toBe(413);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(100))).status).toBe(200);
    });

    it("photos stop at 95% of the quota so records keep syncing: a blob past 950 is 413, a record up to 1000 is 200", async () => {
      const { token } = await attach();
      expect((await send("PUT", `/blobs/${hex()}`, token, new Uint8Array(900))).status).toBe(204);
      const blob = await send("PUT", `/blobs/${hex()}`, token, new Uint8Array(51));
      expect(blob.status).toBe(413);
      // The refusal names the limit photos hit: 950 of the 1000, so 50 bytes of photo room remain.
      expect(blob.headers.get("x-cellar-quota-bytes")).toBe("50");
      expect(await blob.text()).toBe('{"error":"quota_exceeded","usedBytes":900,"maxBytes":950}');
      expect((await send("PUT", `/blobs/${hex()}`, token, new Uint8Array(50))).status).toBe(204);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(50))).status).toBe(200);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(1))).status).toBe(413);
    });

    it("share bytes stop at 95% too", async () => {
      const { token } = await attach();
      const sid = ((await (await send("POST", "/shares", token)).json()) as { id: string }).id;
      expect((await send("PUT", `/shares/${sid}`, token, new Uint8Array(951))).status).toBe(413);
      expect((await send("PUT", `/shares/${sid}`, token, new Uint8Array(950))).status).toBe(204);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(50))).status).toBe(200);
    });

    it("share bytes count against a record PUT too", async () => {
      const { token } = await attach();
      const sid = ((await (await send("POST", "/shares", token)).json()) as { id: string }).id;
      expect((await send("PUT", `/shares/${sid}`, token, new Uint8Array(700))).status).toBe(204);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(400))).status).toBe(413);
      expect((await send("PUT", `/crypt/records/${id()}`, token, new Uint8Array(300))).status).toBe(200);
      // And records count against a share PUT.
      expect((await send("PUT", `/shares/${sid}/blobs/${hex()}`, token, new Uint8Array(1))).status).toBe(413);
    });
  });
});
