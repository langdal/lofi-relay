import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, describe, expect, it } from "vitest";
import worker from "../src/index";
import { webauthn } from "../src/admin/passkeys";
import { sha256Hex } from "../src/crypto";
import { ip, SETUP } from "./helpers";

const ORIGIN = "https://relay.test";
const call = (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
  worker.fetch(
    new Request(`${ORIGIN}${path}`, {
      method,
      headers: { "CF-Connecting-IP": ip(), "X-Admin": "1", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
    env,
    {} as ExecutionContext,
  );
const b64 = (o: unknown) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const credential = (challenge: string, id = "cred-1") => ({ id, response: { clientDataJSON: b64({ challenge }) } });
const reg = () => env.REGISTRY.get(env.REGISTRY.idFromName("global"));

const real = { ...webauthn };
afterEach(() => Object.assign(webauthn, real));

function stubVerifiers(calls: unknown[] = []) {
  webauthn.verifyRegistration = (async (opts: any) => {
    calls.push(opts);
    return { verified: true, registrationInfo: { credential: { id: opts.response.id, publicKey: new Uint8Array([1, 2, 3]), counter: 0 } } };
  }) as any;
  webauthn.verifyAuthentication = (async (opts: any) => {
    calls.push(opts);
    return { verified: true, authenticationInfo: { newCounter: 5 } };
  }) as any;
}

async function registerOptions() {
  const res = await call("POST", "/admin/api/passkeys/register/options", undefined, { "X-Setup-Code": SETUP });
  expect(res.status).toBe(200);
  return (await res.json()) as { challenge: string };
}

async function registerOne(id = "cred-1", name = "laptop") {
  const { challenge } = await registerOptions();
  return call("POST", "/admin/api/passkeys/register/verify", { setupCode: SETUP, name, response: credential(challenge, id) });
}

describe("passkey registration", () => {
  it("options without a setup code, or with a wrong one, are 401", async () => {
    expect((await call("POST", "/admin/api/passkeys/register/options")).status).toBe(401);
    expect((await call("POST", "/admin/api/passkeys/register/options", undefined, { "X-Setup-Code": "nope" })).status).toBe(401);
  });

  it("options need the setup code even with a live session", async () => {
    const token = "session-token-a";
    await reg().createSession(await sha256Hex(token), 60_000);
    expect((await call("POST", "/admin/api/passkeys/register/options", undefined, { Cookie: `__Host-lofi_admin=${token}` })).status).toBe(401);
  });

  it("options are bound to the request host and origin, verify checks them", async () => {
    const calls: any[] = [];
    stubVerifiers(calls);
    const res = await call("POST", "/admin/api/passkeys/register/options", undefined, { "X-Setup-Code": SETUP });
    const opts = (await res.json()) as any;
    expect(opts.rp).toEqual({ name: "lofi-relay", id: "relay.test" });
    await call("POST", "/admin/api/passkeys/register/verify", { setupCode: SETUP, name: "x", response: credential(opts.challenge) });
    expect(calls[0].expectedOrigin).toBe(ORIGIN);
    expect(calls[0].expectedRPID).toBe("relay.test");
    expect(calls[0].expectedChallenge).toBe(opts.challenge);
  });

  it("verify needs the setup code in the body and registers nothing without it", async () => {
    stubVerifiers();
    const { challenge } = await registerOptions();
    const bad = await call("POST", "/admin/api/passkeys/register/verify", { setupCode: "nope", name: "x", response: credential(challenge, "cred-unauth") });
    expect(bad.status).toBe(401);
    expect((await reg().listPasskeys()).map((p) => p.id)).not.toContain("cred-unauth");
  });

  it("a verified registration is listed and can be removed; a replayed challenge is 401", async () => {
    stubVerifiers();
    const { challenge } = await registerOptions();
    const body = { setupCode: SETUP, name: "phone", response: credential(challenge, "cred-reg") };
    expect((await call("POST", "/admin/api/passkeys/register/verify", body)).status).toBe(200);
    expect((await call("POST", "/admin/api/passkeys/register/verify", body)).status).toBe(401);

    const list = await call("GET", "/admin/api/passkeys", undefined, { "X-Setup-Code": SETUP });
    const passkeys = ((await list.json()) as { passkeys: { id: string; name: string }[] }).passkeys;
    expect(passkeys.find((p) => p.id === "cred-reg")?.name).toBe("phone");
    expect((await call("DELETE", "/admin/api/passkeys/cred-reg", undefined, { "X-Setup-Code": SETUP })).status).toBe(204);
    expect((await call("DELETE", "/admin/api/passkeys/cred-reg", undefined, { "X-Setup-Code": SETUP })).status).toBe(404);
  });

  it("a failed cryptographic verification registers nothing", async () => {
    webauthn.verifyRegistration = (async () => ({ verified: false })) as any;
    const before = (await reg().listPasskeys()).length;
    expect((await registerOne("cred-bad")).status).toBe(401);
    expect((await reg().listPasskeys()).length).toBe(before);
  });
});

describe("passkey login", () => {
  it("options return a challenge and need no credentials", async () => {
    const res = await call("POST", "/admin/api/login/options");
    expect(res.status).toBe(200);
    const opts = (await res.json()) as any;
    expect(opts.challenge.length).toBeGreaterThan(20);
    expect(opts.rpId).toBe("relay.test");
  });

  it("verify sets an HttpOnly Secure Strict cookie that opens the admin API; logout ends it", async () => {
    stubVerifiers();
    expect((await registerOne("cred-login")).status).toBe(200);
    const { challenge } = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    const res = await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-login") });
    expect(res.status).toBe(200);
    const set = res.headers.get("Set-Cookie")!;
    // __Host-: the browser only accepts it Secure, with Path=/ and no Domain, so no subdomain can set or shadow it.
    expect(set).toMatch(/^__Host-lofi_admin=[A-Za-z0-9_-]{43};/);
    expect(set.split("; ").slice(1).sort()).toEqual(["HttpOnly", "Max-Age=43200", "Path=/", "SameSite=Strict", "Secure"]);
    expect(set).not.toMatch(/Domain=/i);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();

    const cookie = set.split(";")[0]!;
    expect((await call("GET", "/admin/api/households", undefined, { Cookie: cookie })).status).toBe(200);
    expect((await call("POST", "/admin/api/logout", undefined, { Cookie: cookie })).status).toBe(204);
    expect((await call("GET", "/admin/api/households", undefined, { Cookie: cookie })).status).toBe(401);
  });

  it("a replayed or unknown challenge is 401 and mints no session", async () => {
    stubVerifiers();
    await registerOne("cred-replay");
    const { challenge } = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    const body = { response: credential(challenge, "cred-replay") };
    expect((await call("POST", "/admin/api/login/verify", body)).status).toBe(200);
    const replay = await call("POST", "/admin/api/login/verify", body);
    expect(replay.status).toBe(401);
    expect(replay.headers.get("Set-Cookie")).toBeNull();
    expect((await call("POST", "/admin/api/login/verify", { response: credential("never-issued", "cred-replay") })).status).toBe(401);
  });

  it("a registration challenge cannot be used to log in", async () => {
    stubVerifiers();
    await registerOne("cred-kind");
    const { challenge } = await registerOptions();
    expect((await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-kind") })).status).toBe(401);
  });

  it("an unknown credential id and a failed verification are 401", async () => {
    stubVerifiers();
    const a = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    expect((await call("POST", "/admin/api/login/verify", { response: credential(a.challenge, "no-such") })).status).toBe(401);
    await registerOne("cred-fail");
    webauthn.verifyAuthentication = (async () => ({ verified: false })) as any;
    const b = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    expect((await call("POST", "/admin/api/login/verify", { response: credential(b.challenge, "cred-fail") })).status).toBe(401);
  });

  it("an expired challenge is 401", async () => {
    stubVerifiers();
    await registerOne("cred-exp");
    const { challenge } = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    // Five minutes and a moment later, by the Registry's clock seam.
    await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => Date.now() + 5 * 60_000 + 1));
    try {
      expect((await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-exp") })).status).toBe(401);
    } finally {
      await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => Date.now()));
    }
  });

  it("stores the new signature counter", async () => {
    stubVerifiers();
    await registerOne("cred-ctr");
    const { challenge } = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-ctr") });
    expect((await reg().passkey("cred-ctr"))?.counter).toBe(5);
  });
});

describe("the real library runs in workerd", () => {
  it("generates registration options and rejects a garbage response without throwing out of the route", async () => {
    const { challenge } = await registerOptions();
    const res = await call("POST", "/admin/api/passkeys/register/verify", {
      setupCode: SETUP,
      name: "x",
      response: { id: "x", rawId: "x", type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: b64({ challenge, type: "webauthn.create", origin: ORIGIN }), attestationObject: "AA" } },
    });
    expect(res.status).toBe(401);
  });
});

describe("the admin page", () => {
  it("is HTML with a strict CSP and no CORS", async () => {
    const res = await call("GET", "/admin");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("text/html");
    const csp = res.headers.get("Content-Security-Policy")!;
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
    const nonce = /script-src 'nonce-([^']+)'/.exec(csp)![1];
    expect(await res.text()).toContain(`nonce="${nonce}"`);
  });
});

/** Every row of every table in the Registry's database, to compare before and after. */
const snapshot = () =>
  runInDurableObject(reg(), (_i, s) => {
    const tables = s.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite%' ORDER BY name").toArray();
    return JSON.stringify(tables.map(({ name }) => [name, s.storage.sql.exec(`SELECT * FROM "${name}"`).toArray()]));
  });

describe("challenges live in Registry memory", () => {
  it("login/options writes no SQL row, and its challenge still signs in once", async () => {
    stubVerifiers();
    await registerOne("cred-mem");
    const before = await snapshot();
    expect(before).toContain('"passkeys"');
    const res = await call("POST", "/admin/api/login/options");
    expect(res.status).toBe(200);
    const { challenge } = (await res.json()) as { challenge: string };
    expect(await snapshot()).toBe(before);
    expect((await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-mem") })).status).toBe(200);
    expect((await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-mem") })).status).toBe(401);
  });

  it("there is no challenges table", async () => {
    await runInDurableObject(reg(), (_i, s) => {
      expect(s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'challenges'").toArray()).toEqual([]);
    });
  });
});

describe("throttling and edge cases", () => {
  it("login/options is 429 with Retry-After once one address burns its bucket, and writes no row then", async () => {
    const frozen = Date.now();
    await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => frozen));
    try {
      const addr = "203.0.113.77";
      for (let n = 0; n < 20; n++) {
        expect((await call("POST", "/admin/api/login/options", undefined, { "CF-Connecting-IP": addr })).status).toBe(200);
      }
      const res = await call("POST", "/admin/api/login/options", undefined, { "CF-Connecting-IP": addr });
      expect(res.status).toBe(429);
      expect(Number(res.headers.get("Retry-After"))).toBeGreaterThan(0);
      // another address is unaffected
      expect((await call("POST", "/admin/api/login/options", undefined, { "CF-Connecting-IP": "203.0.113.78" })).status).toBe(200);
    } finally {
      await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => Date.now()));
    }
  });

  it("register/options is throttled per address too", async () => {
    const frozen = Date.now();
    await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => frozen));
    try {
      const h = { "X-Setup-Code": SETUP, "CF-Connecting-IP": "203.0.113.90" };
      for (let n = 0; n < 30; n++) expect((await call("POST", "/admin/api/passkeys/register/options", undefined, h)).status).toBe(200);
      expect((await call("POST", "/admin/api/passkeys/register/options", undefined, h)).status).toBe(429);
    } finally {
      await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => Date.now()));
    }
  });

  it("register options exclude already registered credentials", async () => {
    stubVerifiers();
    await registerOne("cred-excl");
    const opts = (await (await call("POST", "/admin/api/passkeys/register/options", undefined, { "X-Setup-Code": SETUP })).json()) as any;
    expect(opts.excludeCredentials.map((c: any) => c.id)).toContain("cred-excl");
  });

  it("deleting a passkey with a malformed percent escape is 404, not 500", async () => {
    expect((await call("DELETE", "/admin/api/passkeys/%E0%A4%A", undefined, { "X-Setup-Code": SETUP })).status).toBe(404);
  });
});

/** A body of `total` bytes produced on demand, so a test can see how much of it the relay pulled. */
function streamed(total: number, chunk = 64 * 1024) {
  let sent = 0;
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(c) {
        if (sent >= total) return c.close();
        const n = Math.min(chunk, total - sent);
        sent += n;
        c.enqueue(new Uint8Array(n).fill(0x20));
      },
    },
    { highWaterMark: 0 },
  );
  return { stream, sent: () => sent };
}
const streamCall = (path: string, body: ReadableStream<Uint8Array>, headers: Record<string, string> = {}) =>
  worker.fetch(
    new Request(`${ORIGIN}${path}`, { method: "POST", headers: { "CF-Connecting-IP": ip(), "X-Admin": "1", ...headers }, body }),
    env,
    {} as ExecutionContext,
  );

describe("bounded passkey bodies", () => {
  for (const path of ["/admin/api/passkeys/register/verify", "/admin/api/login/verify"]) {
    it(`${path}: a 30 MiB chunked body with no Content-Length is 413 after at most 64 KiB and a chunk`, async () => {
      const body = streamed(30 * 1024 * 1024);
      const res = await streamCall(path, body.stream);
      expect(res.status).toBe(413);
      expect(body.sent()).toBeLessThanOrEqual(64 * 1024 + 64 * 1024);
    });
  }

  it("invalid JSON is 400", async () => {
    const res = await call("POST", "/admin/api/login/verify", undefined, {});
    expect(res.status).toBe(400);
    const bad = await worker.fetch(
      new Request(`${ORIGIN}/admin/api/passkeys/register/verify`, { method: "POST", headers: { "CF-Connecting-IP": ip(), "X-Admin": "1" }, body: "{nope" }),
      env,
      {} as ExecutionContext,
    );
    expect(bad.status).toBe(400);
  });

  it("register/verify takes the admin-setup bucket before it reads the body", async () => {
    const frozen = Date.now();
    await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => frozen));
    try {
      const addr = "203.0.113.91";
      for (let n = 0; n < 30; n++) expect((await reg().limit(`${addr}:admin-setup`, 30, 60_000, 1)).ok).toBe(true);
      const body = streamed(1024);
      const res = await streamCall("/admin/api/passkeys/register/verify", body.stream, { "CF-Connecting-IP": addr });
      expect(res.status).toBe(429);
      expect(body.sent()).toBe(0);
    } finally {
      await (runInDurableObject as any)(reg(), (i: any) => void (i.now = () => Date.now()));
    }
  });
});

describe("admin responses are not cached", () => {
  it("every /admin/api response carries Cache-Control: no-store, refusals included", async () => {
    stubVerifiers();
    await registerOne("cred-nostore");
    const { challenge } = (await (await call("POST", "/admin/api/login/options")).json()) as { challenge: string };
    const login = await call("POST", "/admin/api/login/verify", { response: credential(challenge, "cred-nostore") });
    expect(login.status).toBe(200);
    const logoutCookie = login.headers.get("Set-Cookie")!.split(";")[0]!;
    const h = { "X-Setup-Code": SETUP };
    const responses = [
      login,
      await call("POST", "/admin/api/login/options"),
      await call("GET", "/admin/api/households", undefined, h),
      await call("GET", "/admin/api/usage", undefined, h),
      await call("GET", "/admin/api/passkeys", undefined, h),
      await call("POST", "/admin/api/household-codes", undefined, h),
      await call("POST", "/admin/api/passkeys/register/options", undefined, h),
      await call("GET", "/admin/api/households"),
      await call("GET", "/admin/api/nothing", undefined, h),
      await call("POST", "/admin/api/logout", undefined, { Cookie: logoutCookie }),
    ];
    for (const res of responses) expect(res.headers.get("Cache-Control"), res.url).toBe("no-store");
  });

  it("logout clears the __Host- cookie", async () => {
    const res = await call("POST", "/admin/api/logout");
    expect(res.headers.get("Set-Cookie")).toMatch(/^__Host-lofi_admin=; .*Path=\/;.*Max-Age=0/);
  });
});
