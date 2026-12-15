import { SELF, env, evictAllDurableObjects, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { parseBellProtocol } from "../src/routes/bell";
import { attach, ip, post, SETUP } from "./helpers";

const rid = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const upgrade = (protocol: string | null, path = "/crypt/ws") =>
  SELF.fetch(`https://relay.test${path}`, {
    headers: { Upgrade: "websocket", "CF-Connecting-IP": ip(), ...(protocol === null ? {} : { "Sec-WebSocket-Protocol": protocol }) },
  });

async function open(prefixToken: string): Promise<{ ws: WebSocket; msgs: string[] }> {
  const res = await upgrade(prefixToken);
  expect(res.status).toBe(101);
  expect(res.headers.get("sec-websocket-protocol")).toBe(prefixToken);
  const ws = res.webSocket!;
  ws.accept();
  const msgs: string[] = [];
  ws.addEventListener("message", (e) => {
    msgs.push(e.data as string);
  });
  return { ws, msgs };
}

const put = (token: string, id: string, ifMatch?: string) =>
  SELF.fetch(`https://relay.test/crypt/records/${id}`, {
    method: "PUT",
    body: new Uint8Array([1]),
    headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...(ifMatch === undefined ? {} : { "If-Match": ifMatch }) },
  });
const settle = () => new Promise((r) => setTimeout(r, 50));

describe("parseBellProtocol", () => {
  it("takes the first matching entry", () => {
    expect(parseBellProtocol("junk, prepper.token.abc_-9 , vinsamling.token.zzz")).toEqual({
      entry: "prepper.token.abc_-9",
      app: "prepper",
      token: "abc_-9",
    });
    expect(parseBellProtocol(null)).toBeNull();
    expect(parseBellProtocol("token.abc")).toBeNull();
    expect(parseBellProtocol("Prepper.token.abc")).toBeNull();
  });
});

describe("bell", () => {
  it("accepts the upgrade, echoes the entry, and rings after a PUT", async () => {
    const { token } = await attach();
    const { msgs } = await open(`prepper.token.${token}`);
    const id = rid();
    expect((await put(token, id)).status).toBe(200);
    await settle();
    expect(msgs.map((m) => JSON.parse(m))).toEqual([{ id, version: 1 }]);
  });

  it("rings every socket of the household and none of another", async () => {
    const a = await attach();
    const b = await attach();
    const a1 = await open(`prepper.token.${a.token}`);
    const a2 = await open(`prepper.token.${a.token}`);
    const b1 = await open(`prepper.token.${b.token}`);
    const id = rid();
    await put(a.token, id);
    await settle();
    expect(a1.msgs).toHaveLength(1);
    expect(a2.msgs).toHaveLength(1);
    expect(b1.msgs).toHaveLength(0);
  });

  it("accepts vinsamling prefix; refuses bad token, no header, /sync", async () => {
    const { token } = await attach();
    await open(`vinsamling.token.${token}`);
    expect((await upgrade("prepper.token.bogus")).status).toBe(401);
    expect((await upgrade(null)).status).toBe(401);
    expect((await upgrade(`prepper.token.${token}`, "/sync")).status).toBe(404);
  });

  it("learns the app only while unknown", async () => {
    const mint = async () => ((await (await post("/household-invite", { secret: SETUP })).json()) as { code: string }).code;
    const space = crypto.randomUUID();
    const res = await post("/bootstrap", { secret: await mint(), cellar: space, encrypted: true });
    const { token } = (await res.json()) as { token: string };
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    expect((await reg.household(space))?.app).toBe("unknown");
    await open(`prepper.token.${token}`);
    expect((await reg.household(space))?.app).toBe("prepper");
    await open(`vinsamling.token.${token}`);
    expect((await reg.household(space))?.app).toBe("prepper");

    const v = await attach(crypto.randomUUID(), "vinsamling");
    await open(`prepper.token.${v.token}`);
    expect((await reg.household(v.space))?.app).toBe("vinsamling");
  });

  it("still rings a socket accepted before the household was evicted", async () => {
    const { token } = await attach();
    const { msgs } = await open(`prepper.token.${token}`);
    await evictAllDurableObjects();
    const id = rid();
    await put(token, id);
    await settle();
    expect(msgs.map((m) => JSON.parse(m))).toEqual([{ id, version: 1 }]);
  });

  it("rings nothing on a 412", async () => {
    const { token } = await attach();
    const id = rid();
    await put(token, id);
    const { msgs } = await open(`prepper.token.${token}`);
    expect((await put(token, id, "0")).status).toBe(412);
    await settle();
    expect(msgs).toHaveLength(0);
  });
});

describe("bell client messages", () => {
  // Was "a text message from the client does not break a later ring": messages were accepted and
  // ignored. The apps never send one, so any message now closes that socket with 1008.
  it("a sent message closes that socket with 1008; the others keep ringing", async () => {
    const { token } = await attach();
    const { ws } = await open(`prepper.token.${token}`);
    const other = await open(`prepper.token.${token}`);
    const closed = new Promise<number>((r) => ws.addEventListener("close", (e) => r(e.code)));
    ws.send("hello");
    expect(await closed).toBe(1008);
    expect((await put(token, rid())).status).toBe(200);
    await settle();
    expect(other.msgs).toHaveLength(1);
  });

  it("ping is still answered with pong and leaves the socket open", async () => {
    const { token } = await attach();
    const { ws, msgs } = await open(`prepper.token.${token}`);
    ws.send("ping");
    await settle();
    expect(msgs).toEqual(["pong"]);
    const id = rid();
    await put(token, id);
    await settle();
    expect(msgs.slice(1).map((m) => JSON.parse(m))).toEqual([{ id, version: 1 }]);
  });
});

describe("bell socket cap", () => {
  // Was "the 51st upgrade is 429". The app reconnects every 5 s after any close or refusal, so a
  // refusal became a request storm, and half-open sockets of departed phones could fill the cap.
  // The 51st now connects and the oldest socket is closed with 1013 instead.
  it("a household holds at most 50 sockets: the 51st connects and the oldest is closed with 1013", async () => {
    const { space, token } = await attach();
    const opened: WebSocket[] = [];
    const codes: (number | null)[] = [];
    for (let i = 0; i < 50; i++) {
      const ws = (await open(`prepper.token.${token}`)).ws;
      const at = opened.push(ws) - 1;
      codes.push(null);
      ws.addEventListener("close", (e) => void (codes[at] = e.code));
    }
    const newest = await open(`prepper.token.${token}`);
    await settle();
    expect(codes.filter((c) => c !== null)).toEqual([1013]);
    expect(codes[0]).toBe(1013);
    const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
    const live = await runInDurableObject(hh, (_i, state) => state.getWebSockets().filter((w) => w.readyState === WebSocket.OPEN).length);
    expect(live).toBe(50);
    const id = rid();
    await put(token, id);
    await settle();
    expect(newest.msgs.map((m) => JSON.parse(m))).toEqual([{ id, version: 1 }]);
    // Another household is unaffected.
    const other = await attach();
    await open(`prepper.token.${other.token}`);
  }, 30_000);
});
