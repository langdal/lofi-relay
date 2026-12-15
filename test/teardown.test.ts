import { SELF, env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { executeTeardown } from "../src/teardown";
import { attach, ip, post } from "./helpers";

const auth = (token: string) => ({ Authorization: `Bearer ${token}` });
const authPost = (path: string, token: string, body: unknown = {}) => post(path, body, auth(token));
const send = (method: string, path: string, token: string) =>
  SELF.fetch(`https://relay.test${path}`, { method, headers: { ...auth(token), "CF-Connecting-IP": ip() } });
const me = (token: string) => send("GET", "/me", token);
const reg = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));
const rid = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function addDevice(token: string): Promise<string> {
  const code = ((await (await authPost("/invite", token)).json()) as { code: string }).code;
  const res = await post("/invite/redeem", { code });
  expect(res.status).toBe(200);
  return ((await res.json()) as { token: string }).token;
}

async function openBell(token: string): Promise<{ closed: Promise<void> }> {
  const res = await SELF.fetch("https://relay.test/crypt/ws", {
    headers: { Upgrade: "websocket", "CF-Connecting-IP": ip(), "Sec-WebSocket-Protocol": `prepper.token.${token}` },
  });
  expect(res.status).toBe(101);
  const ws = res.webSocket!;
  ws.accept();
  return { closed: new Promise((r) => ws.addEventListener("close", () => r())) };
}

describe("teardown ballot", () => {
  it("a one-device household is torn down at once, bell closed, records gone", async () => {
    const { space, token } = await attach();
    const bell = await openBell(token);
    const id = rid();
    await SELF.fetch(`https://relay.test/crypt/records/${id}`, { method: "PUT", body: new Uint8Array([1]), headers: { ...auth(token), "CF-Connecting-IP": ip() } });
    const res = await authPost("/teardown", token);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ complete: true });
    expect((await me(token)).status).toBe(401);
    expect(await reg().household(space)).toBeNull();
    expect(await reg().devices(space)).toEqual([]);
    await bell.closed;
    const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
    await runInDurableObject(hh, (_i, state) => {
      expect(state.storage.sql.exec("SELECT 1 FROM records").toArray()).toEqual([]);
      expect(state.storage.sql.exec("SELECT 1 FROM record_chunks").toArray()).toEqual([]);
    });
  });

  it("two devices: propose, /me shows the ballot, /invite is 409, accept completes", async () => {
    const a = await attach();
    const bToken = await addDevice(a.token);
    const prop = await authPost("/teardown", a.token);
    expect(await prop.json()).toEqual({ complete: false });
    const view = (await (await me(bToken)).json()) as { shortId: string; teardown: any };
    expect(view.teardown).toEqual({
      proposedAt: expect.stringMatching(/^\d{4}-\d\d-\d\dT.*Z$/),
      proposedByShortId: expect.stringMatching(/^[2-9A-HJKMNP-Z]{4}$/),
      proposedByLabel: "bootstrap device",
      youAccepted: false,
      devices: [
        { shortId: expect.any(String), label: "bootstrap device", accepted: true },
        { shortId: expect.any(String), label: "invited device", accepted: false },
      ],
    });
    expect(((await (await me(a.token)).json()) as any).teardown.youAccepted).toBe(true);
    expect((await authPost("/invite", a.token)).status).toBe(409);
    expect((await authPost("/teardown", bToken)).status).toBe(409);
    const acc = await authPost("/teardown/accept", bToken);
    expect(acc.status).toBe(200);
    expect(await acc.json()).toEqual({ complete: true });
    expect((await me(a.token)).status).toBe(401);
    expect((await me(bToken)).status).toBe(401);
  });

  it("accept with no proposal is 404; GET /teardown does not exist", async () => {
    const { token } = await attach();
    expect((await authPost("/teardown/accept", token)).status).toBe(404);
    expect((await send("GET", "/teardown", token)).status).toBe(404);
  });

  it("withdraw is 200 {} once, then 404", async () => {
    const a = await attach();
    await addDevice(a.token);
    await authPost("/teardown", a.token);
    const w = await send("DELETE", "/teardown", a.token);
    expect(w.status).toBe(200);
    expect(await w.json()).toEqual({});
    expect((await send("DELETE", "/teardown", a.token)).status).toBe(404);
    expect(((await (await me(a.token)).json()) as any).teardown).toBeUndefined();
  });

  // Was: the proposer revoked the undecided device. Revoking another device during a pending
  // teardown is now 409 (so a ballot cannot be forced by removing the dissenters); the undecided
  // device revoking itself still ripens it.
  it("the last undecided device revoking itself ripens the ballot", async () => {
    const a = await attach();
    const bToken = await addDevice(a.token);
    const devices = (await reg().devices(a.space)) as { id: string; label: string }[];
    const b = devices.find((d) => d.label === "invited device")!;
    await authPost("/teardown", a.token);
    expect((await authPost("/revoke", bToken, { id: b.id })).status).toBe(200);
    expect((await me(a.token)).status).toBe(401);
    expect((await me(bToken)).status).toBe(401);
    expect(await reg().household(a.space)).toBeNull();
  });

  it("while a teardown is pending, revoking another device is 409 and the household is intact", async () => {
    const a = await attach();
    const bToken = await addDevice(a.token);
    const devices = (await reg().devices(a.space)) as { id: string; label: string }[];
    const b = devices.find((d) => d.label === "invited device")!;
    await authPost("/teardown", a.token);
    expect((await authPost("/revoke", a.token, { id: b.id })).status).toBe(409);
    expect(await reg().devices(a.space)).toHaveLength(2);
    expect(await reg().household(a.space)).not.toBeNull();
    expect((await me(bToken)).status).toBe(200);
    // Once withdrawn, revoking another device works again.
    expect((await send("DELETE", "/teardown", a.token)).status).toBe(200);
    expect((await authPost("/revoke", a.token, { id: b.id })).status).toBe(200);
    expect((await me(bToken)).status).toBe(401);
  });

  it("leaving the last undecided device ripens the ballot", async () => {
    const a = await attach();
    const bToken = await addDevice(a.token);
    await authPost("/teardown", a.token);
    expect((await authPost("/leave", bToken)).status).toBe(204);
    expect((await me(a.token)).status).toBe(401);
  });

  it("the proposal deletes pending member invites; redeeming one is 401", async () => {
    const a = await attach();
    await addDevice(a.token);
    const code = ((await (await authPost("/invite", a.token)).json()) as { code: string }).code;
    await authPost("/teardown", a.token);
    expect((await post("/invite/redeem", { code })).status).toBe(401);
  });

  it("redeeming a valid code while a teardown is pending is 409 and does not burn it", async () => {
    const a = await attach();
    await addDevice(a.token);
    const code = await reg().mintInvite(a.space);
    await authPost("/teardown", a.token);
    // Hand-planted: a code that survived the proposal's invite deletion. A real mint racing the proposal is not reproduced.
    await runInDurableObject(reg(), async (_i, state) => {
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code!))))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      state.storage.sql.exec("INSERT INTO invites (code_hash, space, expires_at) VALUES (?, ?, ?)", hash, a.space, Date.now() + 60_000);
    });
    expect((await post("/invite/redeem", { code })).status).toBe(409);
    await runInDurableObject(reg(), (_i, state) => {
      expect(state.storage.sql.exec("SELECT 1 FROM invites WHERE space = ?", a.space).toArray()).toHaveLength(1);
    });
  });

  it("deletes the space's shares and their quota; other spaces are untouched", async () => {
    const a = await attach();
    const other = await attach();
    const mk = async (token: string) => {
      const sid = ((await (await authPost("/shares", token)).json()) as { id: string }).id;
      await SELF.fetch(`https://relay.test/shares/${sid}`, { method: "PUT", body: new Uint8Array(10), headers: { ...auth(token), "CF-Connecting-IP": ip() } });
      return sid;
    };
    const sid = await mk(a.token);
    const osid = await mk(other.token);
    await authPost("/teardown", a.token);
    expect(await reg().shareOwner(sid)).toBeNull();
    expect((await SELF.fetch(`https://relay.test/shares/${sid}`)).status).toBe(404);
    expect(await reg().shareOwner(osid)).toBe(other.space);
    expect((await me(other.token)).status).toBe(200);
  });

  it("the same cellar id can be bootstrapped again and stores records and blobs", async () => {
    const first = await attach();
    await authPost("/teardown", first.token);
    const second = await attach(first.space);
    const h = { ...auth(second.token), "CF-Connecting-IP": ip() };
    const id = rid();
    const rec = await SELF.fetch(`https://relay.test/crypt/records/${id}`, { method: "PUT", body: new Uint8Array([7, 8]), headers: h });
    expect(rec.status).toBe(200);
    const hash = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
    const blob = await SELF.fetch(`https://relay.test/blobs/${hash}`, { method: "PUT", body: new Uint8Array([1, 2, 3]), headers: h });
    expect(blob.status).toBe(204);
    const gotRec = await SELF.fetch(`https://relay.test/crypt/records/${id}`, { headers: h });
    expect([...new Uint8Array(await gotRec.arrayBuffer())]).toEqual([7, 8]);
    const gotBlob = await SELF.fetch(`https://relay.test/blobs/${hash}`, { headers: h });
    expect([...new Uint8Array(await gotBlob.arrayBuffer())]).toEqual([1, 2, 3]);
  });

  it("executeTeardown is idempotent", async () => {
    const a = await attach();
    await executeTeardown(env, a.space);
    await executeTeardown(env, a.space);
    expect((await me(a.token)).status).toBe(401);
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

describe("teardown completeness", () => {
  it("a retried teardown converges: each share's row is dropped right after it is wiped", async () => {
    const a = await attach();
    for (let i = 0; i < 6; i++) expect((await authPost("/shares", a.token)).status).toBe(201);
    expect(await reg().sharesOf(a.space)).toHaveLength(6);
    // A run that dies at the fourth share's wipe.
    let wipes = 0;
    const failing = {
      ...env,
      SHARE: intercept(env.SHARE, "wipe", async (real) => {
        if (++wipes === 4) throw new Error("crash");
        return real();
      }),
    } as typeof env;
    await expect(executeTeardown(failing, a.space)).rejects.toThrow();
    expect(await reg().sharesOf(a.space)).toHaveLength(3);
    expect(await reg().household(a.space)).not.toBeNull();
    await executeTeardown(env, a.space);
    expect(await reg().sharesOf(a.space)).toEqual([]);
    expect(await reg().household(a.space)).toBeNull();
  });

  it("a household holds at most 100 open shares: the 101st POST /shares is 409", async () => {
    const a = await attach();
    for (let i = 0; i < 100; i++) await reg().createShare(a.space);
    expect((await authPost("/shares", a.token)).status).toBe(409);
    expect(await reg().sharesOf(a.space)).toHaveLength(100);
    // Another household is unaffected, and an acked share frees a place.
    const other = await attach();
    expect((await authPost("/shares", other.token)).status).toBe(201);
    const first = (await reg().sharesOf(a.space))[0]!;
    expect((await SELF.fetch(`https://relay.test/shares/${first}/ack`, { method: "POST" })).status).toBe(204);
    expect((await authPost("/shares", a.token)).status).toBe(201);
  }, 30_000);

  it("a record written after the first wipe is gone after the teardown", async () => {
    const a = await attach();
    const id = rid();
    let first = true;
    const racing = {
      ...env,
      HOUSEHOLD: intercept(env.HOUSEHOLD, "wipe", async (real) => {
        const r = await real();
        if (first) {
          first = false;
          // A write that slipped in between the first wipe and the credential delete.
          await env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(a.space)).putRecord(id, new Uint8Array([1, 2, 3]), null, { otherBytes: 0, max: Number.MAX_SAFE_INTEGER });
        }
        return r;
      }),
    } as typeof env;
    await executeTeardown(racing, a.space);
    expect(await reg().household(a.space)).toBeNull();
    const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(a.space));
    expect(await hh.listRecords()).toEqual([]);
  });
});
