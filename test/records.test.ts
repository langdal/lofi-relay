import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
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
      // The bucket comes before the token: a wrong one is 429 too, not 401.
      expect((await SELF.fetch(url(""), { headers: { ...headers, Authorization: "Bearer nope" } })).status).toBe(429);
    } finally {
      await (runInDurableObject as any)(reg, (i: any) => void (i.now = () => Date.now()));
    }
  }, 30_000);
});
