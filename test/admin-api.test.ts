import { SELF, env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "../src/crypto";
import { attach, ip, post, SETUP } from "./helpers";

const reg = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));
const admin = (method: string, path: string, headers: Record<string, string> = { "X-Setup-Code": SETUP, "X-Admin": "1" }, body?: unknown) =>
  SELF.fetch(`https://relay.test/admin/api${path}`, { method, headers: { "CF-Connecting-IP": ip(), ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
const get = (path: string, headers?: Record<string, string>) => admin("GET", path, headers ?? { "X-Setup-Code": SETUP });
const me = (token: string) => SELF.fetch("https://relay.test/me", { headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip() } });
const rid = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const put = (token: string, path: string, body: Uint8Array, extra: Record<string, string> = {}) =>
  SELF.fetch(`https://relay.test${path}`, { method: "PUT", body, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...extra } });

describe("admin auth", () => {
  it("401 without a setup code, with a wrong one, and with an empty one", async () => {
    expect((await get("/households", {})).status).toBe(401);
    expect((await get("/households", { "X-Setup-Code": "nope" })).status).toBe(401);
    expect((await get("/households", { "X-Setup-Code": "" })).status).toBe(401);
  });

  it("an empty, unset or placeholder SETUP_CODE refuses everything, including an empty input and the placeholder", async () => {
    const { SETUP_CODE_PLACEHOLDER } = await import("../src/admin/auth");
    const example = (await import("../.dev.vars.example?raw")).default as string;
    expect(example.trim()).toBe(`SETUP_CODE=${SETUP_CODE_PLACEHOLDER}`);
    for (const code of ["", undefined, "   ", SETUP_CODE_PLACEHOLDER, ` ${SETUP_CODE_PLACEHOLDER} `]) {
      const open = { ...env, SETUP_CODE: code } as unknown as typeof env;
      const { adminAuth, setupCodeMatches } = await import("../src/admin/auth");
      const req = new Request("https://relay.test/admin/api/households", { headers: { "X-Setup-Code": "" } });
      const r = await adminAuth(req, open);
      expect(r).toBeInstanceOf(Response);
      expect((r as Response).status).toBe(401);
      expect(await setupCodeMatches(open, "")).toBe(false);
      expect(await setupCodeMatches(open, SETUP_CODE_PLACEHOLDER)).toBe(false);
    }
  });

  it("a SETUP_CODE shorter than 16 characters (after trim) matches nothing, not even itself; 16 works", async () => {
    const { setupCodeMatches } = await import("../src/admin/auth");
    const with_ = (code: string) => ({ ...env, SETUP_CODE: code }) as typeof env;
    for (const code of ["short", "a".repeat(15), ` ${"b".repeat(15)} `]) {
      expect(await setupCodeMatches(with_(code), code)).toBe(false);
      expect(await setupCodeMatches(with_(code), code.trim())).toBe(false);
    }
    const sixteen = "c".repeat(16);
    expect(await setupCodeMatches(with_(sixteen), sixteen)).toBe(true);
    expect(await setupCodeMatches(with_(sixteen), "c".repeat(15))).toBe(false);
  });

  it("/household-invite is 401 for an empty secret, also when SETUP_CODE itself is empty", async () => {
    expect((await post("/household-invite", { secret: "" })).status).toBe(401);
    const { default: worker } = await import("../src/index");
    const res = await worker.fetch(
      new Request("https://relay.test/household-invite", { method: "POST", headers: { "CF-Connecting-IP": ip() }, body: JSON.stringify({ secret: "" }) }),
      { ...env, SETUP_CODE: "" } as typeof env,
      {} as ExecutionContext,
    );
    expect(res.status).toBe(401);
  });

  it("a mutation without X-Admin: 1 is 401, with it passes", async () => {
    expect((await admin("POST", "/household-codes", { "X-Setup-Code": SETUP })).status).toBe(401);
    expect((await admin("POST", "/household-codes")).status).toBe(200);
  });

  it("a session cookie works, an unknown or expired one does not", async () => {
    const token = rid();
    const hash = await sha256Hex(token);
    expect((await get("/households", { Cookie: `__Host-lofi_admin=${token}` })).status).toBe(401);
    await runInDurableObject(reg(), (_i, s) => {
      s.storage.sql.exec("INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)", hash, Date.now() + 60_000);
    });
    expect((await get("/households", { Cookie: `a=b; __Host-lofi_admin=${token}` })).status).toBe(200);
    await runInDurableObject(reg(), (_i, s) => {
      s.storage.sql.exec("UPDATE sessions SET expires_at = ? WHERE token_hash = ?", Date.now() - 1, hash);
    });
    expect((await get("/households", { Cookie: `__Host-lofi_admin=${token}` })).status).toBe(401);
    expect(await reg().sessionValid(hash)).toBe(false);
  });

  it("admin responses carry no CORS headers and no preflight is answered", async () => {
    const res = await SELF.fetch("https://relay.test/admin/api/households", { headers: { Origin: "https://evil.test", "X-Setup-Code": SETUP, "CF-Connecting-IP": ip() } });
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
    const pre = await SELF.fetch("https://relay.test/admin/api/households", { method: "OPTIONS", headers: { Origin: "https://evil.test" } });
    expect(pre.status).not.toBe(204);
  });
});

describe("admin api", () => {
  it("lists households with app, devices and byte counts", async () => {
    const a = await attach(crypto.randomUUID(), "prepper");
    const b = await attach(crypto.randomUUID(), "vinsamling");
    const r1 = rid();
    expect((await put(a.token, `/crypt/records/${r1}`, new Uint8Array(100))).status).toBe(200);
    expect((await put(b.token, `/blobs/${"a".repeat(64)}`, new Uint8Array(300))).status).toBe(204);
    const list = ((await (await get("/households")).json()) as { households: any[] }).households;
    const ha = list.find((h) => h.id === a.space);
    const hb = list.find((h) => h.id === b.space);
    expect(ha).toMatchObject({ app: "prepper", recoveryVerifier: false, teardownPending: false, bytes: { records: 100, blobs: 0, shares: 0 } });
    expect(ha.devices).toHaveLength(1);
    expect(ha.devices[0]).toEqual({ id: expect.any(String), shortId: expect.stringMatching(/^[2-9A-HJKMNP-Z]{4}$/), label: "bootstrap device", createdAt: expect.stringMatching(/Z$/) });
    expect(ha.createdAt).toMatch(/Z$/);
    expect(hb).toMatchObject({ app: "vinsamling", bytes: { records: 0, blobs: 300, shares: 0 } });
    expect(JSON.stringify(list)).not.toMatch(/token/i);
  });

  it("a household code from the API bootstraps", async () => {
    const res = await admin("POST", "/household-codes");
    const { code, expiresAt } = (await res.json()) as { code: string; expiresAt: number };
    expect(code).toHaveLength(43);
    expect(expiresAt - Date.now()).toBeGreaterThan(6.9 * 24 * 3600_000);
    const boot = await post("/bootstrap", { secret: code, cellar: crypto.randomUUID(), encrypted: true });
    expect(boot.status).toBe(200);
  });

  it("deleting a device makes its /me 401", async () => {
    const a = await attach();
    const list = ((await (await get("/households")).json()) as { households: any[] }).households;
    const dev = list.find((h) => h.id === a.space).devices[0].id;
    expect((await me(a.token)).status).toBe(200);
    expect((await admin("DELETE", `/households/${a.space}/devices/${dev}`)).status).toBe(204);
    expect((await me(a.token)).status).toBe(401);
    expect((await admin("DELETE", `/households/${a.space}/devices/${dev}`)).status).toBe(404);
  });

  it("deleting the last device of a pending teardown runs it", async () => {
    const a = await attach();
    const code = ((await (await SELF.fetch("https://relay.test/invite", { method: "POST", headers: { Authorization: `Bearer ${a.token}`, "CF-Connecting-IP": ip() } })).json()) as { code: string }).code;
    const second = ((await (await post("/invite/redeem", { code })).json()) as { token: string }).token;
    await SELF.fetch("https://relay.test/teardown", { method: "POST", headers: { Authorization: `Bearer ${a.token}`, "CF-Connecting-IP": ip() } });
    const devs = ((await (await get("/households")).json()) as { households: any[] }).households.find((h) => h.id === a.space);
    expect(devs.teardownPending).toBe(true);
    const other = devs.devices.find((d: any) => d.label === "invited device").id;
    expect((await admin("DELETE", `/households/${a.space}/devices/${other}`)).status).toBe(204); // the proposer had accepted: now ripe
    expect(await reg().household(a.space)).toBeNull();
    expect((await me(second)).status).toBe(401);
  });

  it("deleting a household removes its records", async () => {
    const a = await attach();
    const id = rid();
    await put(a.token, `/crypt/records/${id}`, new Uint8Array([1, 2, 3]));
    expect((await admin("DELETE", `/households/${a.space}`)).status).toBe(204);
    expect(await reg().household(a.space)).toBeNull();
    expect((await me(a.token)).status).toBe(401);
    const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(a.space));
    await runInDurableObject(hh, (_i, s) => {
      expect(s.storage.sql.exec("SELECT 1 FROM records").toArray()).toEqual([]);
    });
    expect((await admin("DELETE", `/households/${a.space}`)).status).toBe(404);
  });

  it("resetting the verifier makes a claim with the old key 401", async () => {
    const a = await attach();
    const key = new Uint8Array(32).fill(7);
    const keyB64 = btoa(String.fromCharCode(...key)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const verifier = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", key)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const set = await SELF.fetch("https://relay.test/recovery/verifier", { method: "PUT", headers: { Authorization: `Bearer ${a.token}`, "CF-Connecting-IP": ip() }, body: JSON.stringify({ verifier }) });
    expect(set.status).toBe(201);
    expect((await post("/recovery/claim", { key: keyB64 })).status).toBe(200);
    expect((await admin("DELETE", `/households/${a.space}/recovery-verifier`)).status).toBe(204);
    expect((await post("/recovery/claim", { key: keyB64 })).status).toBe(401);
  });

  it("usage has the estimate shape and counts requests", async () => {
    const a = await attach();
    await me(a.token);
    const u = (await (await get("/usage")).json()) as any;
    expect(u).toMatchObject({
      estimate: true,
      day: new Date().toISOString().slice(0, 10),
      limits: { requests: 100000, rowsWritten: 100000, storageBytes: 5368709120 },
    });
    expect(u.requests).toBeGreaterThan(0);
    expect(u.rowsWritten).toBeGreaterThan(0);
    expect(typeof u.storageBytes).toBe("number");
  });

  it("usage is batched: no usage row until the alarm, then one row per day, and no double counting", async () => {
    await runInDurableObject(reg(), (_i, s) => s.storage.sql.exec("DELETE FROM usage"));
    await runDurableObjectAlarm(reg()); // clear pending
    await runInDurableObject(reg(), (_i, s) => s.storage.sql.exec("DELETE FROM usage"));
    // Read straight from the Registry, which counts nothing itself.
    const today = async () => (await reg().usageToday()).requests;
    const before = await today();
    // A well-formed unknown token: one Registry call each (a malformed one is refused before any call).
    for (let i = 0; i < 5; i++) await me(rid());
    await runInDurableObject(reg(), (_i, s) => expect(s.storage.sql.exec("SELECT 1 FROM usage").toArray()).toEqual([]));
    const mid = await today();
    expect(mid).toBe(before + 5);
    expect(await runDurableObjectAlarm(reg())).toBe(true);
    await runInDurableObject(reg(), (_i, s) => {
      const rows = s.storage.sql.exec("SELECT day, requests FROM usage").toArray() as { day: string; requests: number }[];
      expect(rows).toHaveLength(1);
      expect(rows[0]!.requests).toBe(mid + 1); // the alarm is a request too
    });
    expect(await today()).toBe(mid + 1); // flushed, not counted twice
  });

  it("a failed setAlarm does not leave the flush unscheduled forever: the next count schedules again", async () => {
    await (runInDurableObject as any)(reg(), async (i: any, state: DurableObjectState) => {
      await state.storage.deleteAlarm();
      i.flushScheduled = false;
      const real = state.storage.setAlarm.bind(state.storage);
      let fail = true;
      (state.storage as any).setAlarm = (t: number) => (fail ? Promise.reject(new Error("storage down")) : real(t));
      try {
        i.count("requests", 1);
        await new Promise((r) => setTimeout(r, 10));
        fail = false;
        i.count("requests", 1);
        await new Promise((r) => setTimeout(r, 10));
        expect(await state.storage.getAlarm()).not.toBeNull();
      } finally {
        (state.storage as any).setAlarm = real;
      }
    });
  });

  it("counts every Durable Object call a request makes", async () => {
    const a = await attach();
    const requests = async () => (await reg().usageToday()).requests;
    const r0 = await requests();
    const head = await SELF.fetch(`https://relay.test/blobs/${"c".repeat(64)}`, { method: "HEAD", headers: { Authorization: `Bearer ${a.token}`, "CF-Connecting-IP": ip() } });
    expect(head.status).toBe(404);
    const r1 = await requests();
    expect(r1 - r0).toBe(2); // access + hasBlob
    await me(a.token);
    const r2 = await requests();
    expect(r2 - r1).toBe(1); // access alone
    const anon = await SELF.fetch("https://relay.test/me", { headers: { "CF-Connecting-IP": ip() } });
    expect(anon.status).toBe(401);
    expect((await requests()) - r2).toBe(0); // no token: refused before any Durable Object call
    expect((await me(rid())).status).toBe(401);
    const r3 = await requests();
    expect(r3 - r2).toBe(1); // a refused well-formed token still made its one call
    // A route whose fan-out is not prepaid: limit, adminHouseholds, two per household, then the report.
    const list = (await (await get("/households")).json()) as { households: unknown[] };
    expect((await requests()) - r3).toBe(2 + 2 * list.households.length + 1);
  });

  it("a malformed percent escape in a household or device id is 404, not 500", async () => {
    const a = await attach();
    expect((await admin("DELETE", "/households/%E0%A4%A")).status).toBe(404);
    expect((await get("/households/%E0%A4%A/export")).status).toBe(404);
    expect((await admin("DELETE", `/households/${a.space}/devices/%E0%A4%A`)).status).toBe(404);
  });

  it("unknown household or route is 404", async () => {
    expect((await admin("DELETE", "/households/nope")).status).toBe(404);
    expect((await get("/nothing")).status).toBe(404);
  });
});
