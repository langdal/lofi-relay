import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

const SETUP = "test-setup-code-long";
let n = 0;
const ip = () => `10.0.${Math.floor(++n / 250)}.${n % 250}`;

function post(path: string, body: unknown, headers: Record<string, string> = {}) {
  return SELF.fetch(`https://relay.test${path}`, {
    method: "POST",
    headers: { "CF-Connecting-IP": ip(), ...headers },
    body: JSON.stringify(body),
  });
}
const get = (path: string, token: string, headers: Record<string, string> = {}) =>
  SELF.fetch(`https://relay.test${path}`, { headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...headers } });
const authPost = (path: string, token: string, body: unknown = {}) =>
  post(path, body, { Authorization: `Bearer ${token}` });

async function mintCode(): Promise<string> {
  const res = await post("/household-invite", { secret: SETUP });
  expect(res.status).toBe(200);
  return ((await res.json()) as { code: string }).code;
}
async function attach(space = crypto.randomUUID(), app = "prepper") {
  const res = await post("/bootstrap", { secret: await mintCode(), cellar: space, encrypted: true, app });
  expect(res.status).toBe(200);
  return { space, token: ((await res.json()) as { token: string }).token };
}
const registry = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));

describe("bootstrap and /me", () => {
  it("bootstraps with a household code and answers /me with a shortId", async () => {
    const { token } = await attach();
    expect(token).toHaveLength(43);
    const me = await get("/me", token);
    expect(me.status).toBe(200);
    expect(await me.json()).toEqual({ shortId: expect.stringMatching(/^[2-9A-HJKMNP-Z]{4}$/) });
  });

  it("stores app, falling back to unknown for an invalid one", async () => {
    const a = await attach(crypto.randomUUID(), "prepper");
    const b = await attach(crypto.randomUUID(), "Not Valid!");
    const c = await attach(crypto.randomUUID(), "x".repeat(33));
    for (const [r, app] of [[a, "prepper"], [b, "unknown"], [c, "unknown"]] as const) {
      expect((await registry().household(r.space))?.app).toBe(app);
    }
  });

  it("burns the code: a second use is 401", async () => {
    const code = await mintCode();
    const body = (cellar: string) => ({ secret: code, cellar, encrypted: true });
    expect((await post("/bootstrap", body(crypto.randomUUID()))).status).toBe(200);
    expect((await post("/bootstrap", body(crypto.randomUUID()))).status).toBe(401);
  });

  it("409s encrypted:false without burning the code", async () => {
    const code = await mintCode();
    const cellar = crypto.randomUUID();
    expect((await post("/bootstrap", { secret: code, cellar, encrypted: false })).status).toBe(409);
    expect((await post("/bootstrap", { secret: code, cellar })).status).toBe(409);
    expect((await post("/bootstrap", { secret: code, cellar, encrypted: true })).status).toBe(200);
  });

  it("401s the setup code itself, an empty cellar, and an existing household (code not burned)", async () => {
    expect((await post("/bootstrap", { secret: SETUP, cellar: crypto.randomUUID(), encrypted: true })).status).toBe(401);
    const { space } = await attach();
    const code = await mintCode();
    expect((await post("/bootstrap", { secret: code, cellar: "", encrypted: true })).status).toBe(401);
    expect((await post("/bootstrap", { secret: code, cellar: space, encrypted: true })).status).toBe(401);
    expect((await post("/bootstrap", { secret: code, cellar: crypto.randomUUID(), encrypted: true })).status).toBe(200);
  });

  it("a cellar id outside ^[A-Za-z0-9_-]{1,64}$ is 401 at both routes and does not burn the code", async () => {
    for (const [route, field] of [["/bootstrap", "secret"], ["/household-invite/redeem", "code"]] as const) {
      const code = await mintCode();
      for (const cellar of ["x".repeat(200), "x".repeat(65), "a/b", "a b", "kælder", "a.b"]) {
        expect((await post(route, { [field]: code, cellar, encrypted: true })).status).toBe(401);
      }
      expect((await post(route, { [field]: code, cellar: `A-z_${crypto.randomUUID()}`.padEnd(64, "9"), encrypted: true })).status).toBe(200);
    }
  });

  it("household-invite/redeem behaves like bootstrap on the same code table", async () => {
    const code = await mintCode();
    const cellar = crypto.randomUUID();
    expect((await post("/household-invite/redeem", { code, cellar, encrypted: false })).status).toBe(409);
    const ok = await post("/household-invite/redeem", { code, cellar, encrypted: true });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { token: string }).token).toHaveLength(43);
    expect((await post("/household-invite/redeem", { code, cellar: crypto.randomUUID(), encrypted: true })).status).toBe(401);
  });

  it("401s an expired household code", async () => {
    const code = await mintCode();
    await runInDurableObject(registry(), (_i, state) => {
      state.storage.sql.exec("UPDATE household_codes SET expires_at = 1");
    });
    expect((await post("/bootstrap", { secret: code, cellar: crypto.randomUUID(), encrypted: true })).status).toBe(401);
  });

  it("413s an oversized body through the CORS path", async () => {
    const res = await SELF.fetch("https://relay.test/bootstrap", {
      method: "POST",
      headers: { Origin: "https://app.example", "Content-Length": "29360129" },
      body: "x",
    });
    expect(res.status).toBe(413);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("https://app.example");
  });
});

describe("/household-invite", () => {
  it("401s a wrong secret, and the 6th call from one IP is 429 with Retry-After", async () => {
    const h = { "CF-Connecting-IP": "203.0.113.7" };
    expect((await post("/household-invite", { secret: "nope" }, h)).status).toBe(401);
    for (let i = 0; i < 4; i++) expect((await post("/household-invite", { secret: SETUP }, h)).status).toBe(200);
    const sixth = await post("/household-invite", { secret: SETUP }, h);
    expect(sixth.status).toBe(429);
    expect(Number(sixth.headers.get("Retry-After"))).toBeGreaterThan(0);
  });

  it("shares its budget with /bootstrap", async () => {
    const h = { "CF-Connecting-IP": "203.0.113.8" };
    for (let i = 0; i < 5; i++) await post("/bootstrap", { secret: "x", cellar: "c", encrypted: true }, h);
    expect((await post("/household-invite", { secret: SETUP }, h)).status).toBe(429);
  });
});

describe("bounded JSON bodies", () => {
  it("a body over 16 KiB is 413 at the JSON routes (membership and recovery)", async () => {
    const big = JSON.stringify({ code: "x".repeat(20 * 1024) });
    for (const path of ["/invite/redeem", "/household-invite/redeem", "/bootstrap", "/recovery/claim"]) {
      const res = await SELF.fetch(`https://relay.test${path}`, { method: "POST", headers: { "CF-Connecting-IP": ip() }, body: big });
      expect(res.status, path).toBe(413);
    }
    // Just under the cap still parses (and is simply an unknown code).
    const fits = JSON.stringify({ code: "x".repeat(16 * 1024 - 20) });
    expect((await SELF.fetch("https://relay.test/invite/redeem", { method: "POST", headers: { "CF-Connecting-IP": ip() }, body: fits })).status).toBe(401);
  });
});

describe("invites, devices, revoke, leave", () => {
  it("invites a second device into the same space and lists both", async () => {
    const { space, token } = await attach();
    const inv = await authPost("/invite", token);
    expect(inv.status).toBe(200);
    const { code } = (await inv.json()) as { code: string };
    const red = await post("/invite/redeem", { code });
    expect(red.status).toBe(200);
    const joined = (await red.json()) as { token: string; cellar: string };
    expect(joined.cellar).toBe(space);
    expect((await post("/invite/redeem", { code })).status).toBe(401);

    const list = (await (await get("/devices", token)).json()) as { devices: { id: string; shortId: string; label: string }[] };
    expect(list.devices.map((d) => d.label)).toEqual(["bootstrap device", "invited device"]);
    expect(list.devices[0].shortId).not.toBe(list.devices[1].shortId);
  });

  it("401s /invite and /devices without a valid token", async () => {
    expect((await post("/invite", {})).status).toBe(401);
    expect((await authPost("/invite", "bogus")).status).toBe(401);
    expect((await get("/devices", "bogus")).status).toBe(401);
  });

  it("401s an expired member invite", async () => {
    const { token } = await attach();
    const { code } = (await (await authPost("/invite", token)).json()) as { code: string };
    await runInDurableObject(registry(), (_i, state) => {
      state.storage.sql.exec("UPDATE invites SET expires_at = 1");
    });
    expect((await post("/invite/redeem", { code })).status).toBe(401);
  });

  it("revokes another device, 404s an id from another space", async () => {
    const a = await attach();
    const { code } = (await (await authPost("/invite", a.token)).json()) as { code: string };
    const b = (await (await post("/invite/redeem", { code })).json()) as { token: string };
    const devs = ((await (await get("/devices", a.token)).json()) as { devices: { id: string }[] }).devices;
    const other = await attach();
    const otherId = ((await (await get("/devices", other.token)).json()) as { devices: { id: string }[] }).devices[0].id;
    expect((await authPost("/revoke", a.token, { id: otherId })).status).toBe(404);
    const res = await authPost("/revoke", a.token, { id: devs[1].id });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({});
    expect((await get("/me", b.token)).status).toBe(401);
    expect((await get("/me", a.token)).status).toBe(200);
  });

  it("leaves with 204, and a second leave is 401", async () => {
    const { token } = await attach();
    expect((await authPost("/leave", token)).status).toBe(204);
    expect((await authPost("/leave", token)).status).toBe(401);
  });
});

describe("rate limits", () => {
  it("returns 429, not 401, on the 61st /me from one IP", async () => {
    const { token } = await attach();
    const h = { "CF-Connecting-IP": "198.51.100.9" };
    // Frozen registry clock: the bucket cannot refill however slow the runner is.
    const frozen = Date.now();
    await (runInDurableObject as any)(registry(), (i: any) => void (i.now = () => frozen));
    try {
      for (let i = 0; i < 60; i++) expect((await get("/me", token, h)).status).toBe(200);
      const res = await get("/me", token, h);
      expect(res.status).toBe(429);
      expect(Number(res.headers.get("Retry-After"))).toBeGreaterThan(0);
      // The bucket comes before the token: a wrong (well-formed) token is 429 as well.
      expect((await get("/me", "w".repeat(43), h)).status).toBe(429);
      // No token, or one of a shape this relay never issues, is 401 before the bucket (no Durable
      // Object call). It was 429; a 401 here cannot unpair a real device, whose token is well formed.
      expect((await get("/me", "not-a-token", h)).status).toBe(401);
      expect((await SELF.fetch("https://relay.test/me", { headers: h })).status).toBe(401);
    } finally {
      await (runInDurableObject as any)(registry(), (i: any) => void (i.now = () => Date.now()));
    }
  });

  it("429s the 11th /invite/redeem from one IP", async () => {
    const h = { "CF-Connecting-IP": "198.51.100.10" };
    for (let i = 0; i < 10; i++) expect((await post("/invite/redeem", { code: "x" }, h)).status).toBe(401);
    expect((await post("/invite/redeem", { code: "x" }, h)).status).toBe(429);
  });

  it("turns authenticate-bucket exhaustion into 401 on /devices", async () => {
    const { token } = await attach();
    const h = { "CF-Connecting-IP": "198.51.100.11" };
    // Frozen clock: 61 requests may take over a second, which would refill a token.
    const frozen = Date.now();
    await (runInDurableObject as any)(registry(), (i: any) => void (i.now = () => frozen));
    try {
      for (let i = 0; i < 60; i++) expect((await get("/devices", token, h)).status).toBe(200);
      expect((await get("/devices", token, h)).status).toBe(401);
    } finally {
      await (runInDurableObject as any)(registry(), (i: any) => void (i.now = () => Date.now()));
    }
  });
});

describe("touch", () => {
  it("writes last_activity_at at most once per 10 minutes", async () => {
    const { space } = await attach();
    const reg = registry();
    expect((await reg.household(space))?.lastActivityAt).toBeNull();
    await reg.touch(space);
    const first = (await reg.household(space))?.lastActivityAt;
    expect(first).not.toBeNull();
    await runInDurableObject(reg, (_i, state) => {
      state.storage.sql.exec("UPDATE households SET last_activity_at = 'sentinel' WHERE id = ?", space);
    });
    await reg.touch(space);
    expect((await reg.household(space))?.lastActivityAt).toBe("sentinel");
  });
});
