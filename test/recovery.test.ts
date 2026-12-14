import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { sha256Base64url } from "../src/crypto";
import { attach, ip, post } from "./helpers";

const auth = (token: string) => ({ Authorization: `Bearer ${token}` });
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const newKey = () => b64u(crypto.getRandomValues(new Uint8Array(32)));
const verifierOf = async (key: string) => {
  const bin = atob(key.replace(/-/g, "+").replace(/_/g, "/") + "=");
  return sha256Base64url(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
};
const put = (token: string, body: unknown) =>
  SELF.fetch("https://relay.test/recovery/verifier", {
    method: "PUT",
    headers: { ...auth(token), "CF-Connecting-IP": ip() },
    body: JSON.stringify(body),
  });
const claim = (key: unknown, address = ip()) => post("/recovery/claim", { key }, { "CF-Connecting-IP": address });
const get = (path: string, token?: string) =>
  SELF.fetch(`https://relay.test${path}`, { headers: { ...(token ? auth(token) : {}), "CF-Connecting-IP": ip() } });

describe("PUT /recovery/verifier", () => {
  it("201 first, 204 same, 409 different without current, 200 with correct current", async () => {
    const { token } = await attach();
    const k1 = newKey();
    const v1 = await verifierOf(k1);
    const r1 = await put(token, { verifier: v1 });
    expect(r1.status).toBe(201);
    expect(await r1.json()).toEqual({});
    expect((await put(token, { verifier: v1 })).status).toBe(204);
    const v2 = await verifierOf(newKey());
    const r409 = await put(token, { verifier: v2 });
    expect(r409.status).toBe(409);
    expect(await r409.json()).toEqual({});
    expect((await put(token, { verifier: v2, current: newKey() })).status).toBe(409);
    const ok = await put(token, { verifier: v2, current: k1 });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({});
    expect((await put(token, { verifier: v2 })).status).toBe(204);
  });

  it("400 for malformed verifier or current, 401 without a token", async () => {
    const { token } = await attach();
    const v = await verifierOf(newKey());
    expect((await put(token, {})).status).toBe(400);
    expect((await put(token, { verifier: "short" })).status).toBe(400);
    expect((await put(token, { verifier: v + "=" })).status).toBe(400);
    expect((await put(token, { verifier: v, current: "nope" })).status).toBe(400);
    const res = await SELF.fetch("https://relay.test/recovery/verifier", { method: "PUT", body: JSON.stringify({ verifier: v }) });
    expect(res.status).toBe(401);
  });

  it("409 when another household already holds the verifier", async () => {
    const a = await attach();
    const b = await attach();
    const v = await verifierOf(newKey());
    expect((await put(a.token, { verifier: v })).status).toBe(201);
    expect((await put(b.token, { verifier: v })).status).toBe(409);
  });
});

describe("POST /recovery/claim", () => {
  it("a right key mints a recovered device that reads the household's records", async () => {
    const { space, token } = await attach();
    const key = newKey();
    await put(token, { verifier: await verifierOf(key) });
    const id = b64u(crypto.getRandomValues(new Uint8Array(32)));
    await SELF.fetch(`https://relay.test/crypt/records/${id}`, { method: "PUT", body: new Uint8Array([7]), headers: { ...auth(token), "CF-Connecting-IP": ip() } });
    const res = await claim(key);
    expect(res.status).toBe(200);
    const got = (await res.json()) as { token: string; cellar: string };
    expect(got.cellar).toBe(space);
    expect(got.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const read = await get(`/crypt/records/${id}`, got.token);
    expect(read.status).toBe(200);
    expect(new Uint8Array(await read.arrayBuffer())).toEqual(new Uint8Array([7]));
    const devices = (await (await get("/devices", got.token)).json()) as { devices: { label: string; shortId: string }[] };
    expect(devices.devices).toHaveLength(2);
    const rec = devices.devices.find((d) => d.label === "recovered device")!;
    expect(rec.shortId).toMatch(/^[2-9A-HJKMNP-Z]{4}$/);
  });

  it("a wrong key is 401 and adds no device; malformed key is 400", async () => {
    const { token } = await attach();
    await put(token, { verifier: await verifierOf(newKey()) });
    const count = async () => ((await (await get("/devices", token)).json()) as { devices: unknown[] }).devices.length;
    expect(await count()).toBe(1);
    expect((await claim(newKey())).status).toBe(401);
    expect(await count()).toBe(1);
    expect((await claim("not a key")).status).toBe(400);
    expect((await claim(undefined)).status).toBe(400);
    expect((await claim("AAAA")).status).toBe(400);
  });

  it("the 6th claim in a minute from one IP is 429", async () => {
    const address = "203.0.113.9";
    for (let i = 0; i < 5; i++) expect((await claim(newKey(), address)).status).toBe(401);
    const sixth = await claim(newKey(), address);
    expect(sixth.status).toBe(429);
    expect(sixth.headers.get("Retry-After")).toMatch(/^\d+$/);
    expect((await claim(newKey(), "203.0.113.10")).status).toBe(401);
  });

  it("is 409 while a teardown is pending", async () => {
    const { token } = await attach();
    const key = newKey();
    await put(token, { verifier: await verifierOf(key) });
    const inv = ((await (await post("/invite", {}, auth(token))).json()) as { code: string }).code;
    await post("/invite/redeem", { code: inv });
    expect((await post("/teardown", {}, auth(token))).status).toBe(200);
    expect((await claim(key)).status).toBe(409);
  });
});

describe("GET /capabilities", () => {
  it("is the exact encrypted-only body for an authed caller; 401 otherwise; /ai/* is 404", async () => {
    const { token } = await attach();
    const res = await get("/capabilities", token);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      aiReview: false,
      aiLabelRead: false,
      aiIdentityRead: false,
      aiRecipeRead: false,
      encryptedOnly: true,
      recoveryClaim: true,
    });
    expect((await get("/capabilities")).status).toBe(401);
    expect((await post("/ai/review", {}, auth(token))).status).toBe(404);
  });
});
