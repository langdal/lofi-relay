import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { attach, ip, SETUP } from "./helpers";

type Entry = { name: string; data: Uint8Array };

function readTar(buf: Uint8Array): Entry[] {
  const out: Entry[] = [];
  const dec = new TextDecoder();
  let at = 0;
  for (;;) {
    const h = buf.subarray(at, at + 512);
    if (h.length < 512 || h.every((b) => b === 0)) break;
    const name = dec.decode(h.subarray(0, 100)).replace(/\0.*$/, "");
    const size = parseInt(dec.decode(h.subarray(124, 135)), 8);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i]!;
    expect(parseInt(dec.decode(h.subarray(148, 154)), 8)).toBe(sum);
    out.push({ name, data: buf.slice(at + 512, at + 512 + size) });
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

const fill = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 31 + (i >> 8)) & 255);
/** toEqual walks big typed arrays element by element in the matcher, which is very slow. */
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
const rid = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const put = (token: string, path: string, body: Uint8Array, extra: Record<string, string> = {}) =>
  SELF.fetch(`https://relay.test${path}`, { method: "PUT", body, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...extra } });
const exportOf = (space: string) =>
  SELF.fetch(`https://relay.test/admin/api/households/${space}/export`, { headers: { "X-Setup-Code": SETUP, "CF-Connecting-IP": ip() } });

describe("export", () => {
  it("streams a tar: manifest first, records with a 4-byte version, blobs verbatim", async () => {
    const a = await attach(crypto.randomUUID(), "vinsamling");
    const r1 = rid();
    const r2 = rid();
    const big = fill(3 * 1024 * 1024 + 17); // spans chunks
    await put(a.token, `/crypt/records/${r1}`, new Uint8Array([9, 8, 7]));
    await put(a.token, `/crypt/records/${r1}`, new Uint8Array([9, 8, 7, 6]), { "If-Match": "1" }); // version 2
    await put(a.token, `/crypt/records/${r2}`, big);
    const hash = "ab".repeat(32);
    const photo = fill(2_500_000);
    await put(a.token, `/blobs/${hash}`, photo);
    // a second household's data must not leak in
    const other = await attach();
    await put(other.token, `/crypt/records/${rid()}`, new Uint8Array([1]));

    const res = await exportOf(a.space);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/x-tar");
    expect(res.headers.get("content-disposition")).toBe(`attachment; filename="vinsamling-${a.space}.tar"`);
    const entries = readTar(new Uint8Array(await res.arrayBuffer()));

    expect(entries.map((e) => e.name)).toEqual(["manifest.json", ...[r1, r2].sort().map((r) => `records/${r}`), `blobs/${hash}`]);
    const manifest = JSON.parse(new TextDecoder().decode(entries[0]!.data));
    expect(manifest).toEqual({
      format: "lofi-relay-export",
      version: 1,
      household: { id: a.space, app: "vinsamling", encrypted: true, createdAt: expect.stringMatching(/Z$/) },
      exportedAt: expect.stringMatching(/Z$/),
    });
    const rec = (id: string) => entries.find((e) => e.name === `records/${id}`)!.data;
    expect(new DataView(rec(r1).buffer, rec(r1).byteOffset).getUint32(0, false)).toBe(2);
    expect([...rec(r1).slice(4)]).toEqual([9, 8, 7, 6]);
    expect(new DataView(rec(r2).buffer, rec(r2).byteOffset).getUint32(0, false)).toBe(1);
    expect(same(rec(r2).slice(4), big)).toBe(true);
    expect(same(entries.find((e) => e.name === `blobs/${hash}`)!.data, photo)).toBe(true);
  });

  it("an empty household exports just the manifest; an unknown one is 404; auth is required", async () => {
    const a = await attach();
    const entries = readTar(new Uint8Array(await (await exportOf(a.space)).arrayBuffer()));
    expect(entries.map((e) => e.name)).toEqual(["manifest.json"]);
    expect((await exportOf("nope")).status).toBe(404);
    const anon = await SELF.fetch(`https://relay.test/admin/api/households/${a.space}/export`, { headers: { "CF-Connecting-IP": ip() } });
    expect(anon.status).toBe(401);
  });
});
