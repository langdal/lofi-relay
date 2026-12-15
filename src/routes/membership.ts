import { setupCodeMatches } from "../admin/auth";
import { prepay } from "../calls";
import type { Env } from "../env";
import { bearerToken, clientIp, empty, json, readBody, tooMany, wellFormedToken } from "../http";
import { executeTeardown } from "../teardown";
import type { AuthResult, Registry } from "../registry";

const HOUSEHOLD_CODE_TTL_MS = 7 * 24 * 3600_000;

type Stub = DurableObjectStub<Registry>;
type Parsed = { body: Record<string, unknown> } | { response: Response };

/** The JSON routes' bodies are a few short strings; nothing larger is read into memory. */
const MAX_JSON_BODY = 16 * 1024;

async function parse(req: Request): Promise<Parsed> {
  const raw = await readBody(req, MAX_JSON_BODY);
  if (raw === "too-large") return { response: empty(413) };
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(raw));
    return { body: v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {} };
  } catch {
    return { body: {} };
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");

/**
 * Token from the header, checked by the registry; a failure is the response to return.
 * `calls`: the request's Durable Object calls on success, this one included (calls.ts).
 */
export async function authed(
  req: Request,
  env: Env,
  reg: Stub,
  bucket: string | null,
  calls: number,
): Promise<{ ok: Extract<AuthResult, { kind: "ok" }> } | { response: Response }> {
  const token = bearerToken(req);
  if (!wellFormedToken(token)) return { response: empty(401) };
  const r = await reg.authenticate(token, clientIp(req), bucket, prepay(env, calls));
  if (r.kind === "ok") return { ok: r };
  return { response: r.kind === "limited" ? tooMany(r.retryAfterMs) : empty(401) };
}

/** A dedicated bucket (429). `calls` as for `authed`. */
export async function limited(env: Env, reg: Stub, req: Request, tag: string, max: number, calls: number): Promise<Response | null> {
  const l = await reg.limit(`${clientIp(req)}:${tag}`, max, 60_000, prepay(env, calls));
  return l.ok ? null : tooMany(l.retryAfterMs);
}

/** Routes of PROTOCOL §6 (credentials). Returns null when the path is not one of them. */
export async function handleMembership(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  const reg: Stub = env.REGISTRY.get(env.REGISTRY.idFromName("global"));

  if (m === "POST" && pathname === "/bootstrap") {
    const hit = await limited(env, reg, req, "setup-secret", 5, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.bootstrap(str(p.body.secret), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined);
    return joinResponse(r);
  }

  if (m === "POST" && pathname === "/household-invite") {
    const hit = await limited(env, reg, req, "setup-secret", 5, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    if (!(await setupCodeMatches(env, str(p.body.secret)))) return empty(401);
    return json({ code: (await reg.mintHouseholdCode(HOUSEHOLD_CODE_TTL_MS)).code });
  }

  if (m === "POST" && pathname === "/household-invite/redeem") {
    const hit = await limited(env, reg, req, "/household-invite/redeem", 10, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    return joinResponse(
      await reg.redeemHouseholdCode(str(p.body.code), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined),
    );
  }

  if (m === "POST" && pathname === "/invite") {
    const a = await authed(req, env, reg, "/invite", 2);
    if ("response" in a) return a.response;
    const code = await reg.mintInvite(a.ok.space);
    return code === null ? empty(409) : json({ code });
  }

  if (m === "POST" && pathname === "/invite/redeem") {
    const hit = await limited(env, reg, req, "/invite/redeem", 10, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.redeemInvite(str(p.body.code));
    if (r === "teardown") return empty(409);
    return r ? json(r) : empty(401);
  }

  if (m === "POST" && pathname === "/revoke") {
    const a = await authed(req, env, reg, "/revoke", 3);
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.revoke(a.ok.space, str(p.body.id), a.ok.deviceId);
    if (r === "teardown") return empty(409);
    if (!r) return empty(404);
    if (await reg.isRipe(a.ok.space)) await executeTeardown(env, a.ok.space);
    return json({});
  }

  if (m === "POST" && pathname === "/leave") {
    const a = await authed(req, env, reg, "/leave", 3);
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    await reg.leave(bearerToken(req)!);
    if (await reg.isRipe(a.ok.space)) await executeTeardown(env, a.ok.space);
    return empty(204);
  }

  if ((pathname === "/teardown" && (m === "POST" || m === "DELETE")) || (pathname === "/teardown/accept" && m === "POST")) {
    const a = await authed(req, env, reg, "/teardown", m === "DELETE" ? 2 : 3);
    if ("response" in a) return a.response;
    const { space, deviceId } = a.ok;
    if (m === "POST" && pathname === "/teardown") {
      if (!(await reg.proposeTeardown(deviceId, space))) return empty(409);
    } else if (m === "POST") {
      if (!(await reg.acceptTeardown(deviceId, space))) return empty(404);
    } else {
      return (await reg.withdrawTeardown(space)) ? json({}) : empty(404);
    }
    const complete = await reg.isRipe(space);
    if (complete) await executeTeardown(env, space);
    return json({ complete });
  }

  if (m === "GET" && pathname === "/devices") {
    const a = await authed(req, env, reg, "/devices", 2);
    if ("response" in a) return a.response;
    return json({ devices: await reg.devices(a.ok.space) });
  }

  if (m === "GET" && pathname === "/me") {
    // One call: the /me bucket first (429, never 401: a 401 unpairs the phone), then the token.
    // A token of a shape this relay never issues cannot be a device, so it is 401 before that call.
    const token = bearerToken(req);
    if (!wellFormedToken(token)) return empty(401);
    const a = await reg.access({ token, ip: clientIp(req), limit: { key: "/me", max: 60 }, bucket: null, me: true, calls: prepay(env, 1) });
    if (a.kind === "limited") return tooMany(a.retryAfterMs);
    return a.kind === "ok" && a.me ? json(a.me) : empty(401);
  }

  return null;
}

function joinResponse(r: Awaited<ReturnType<Stub["bootstrap"]>>): Response {
  if (r === "unauthorized") return empty(401);
  if (r === "not-encrypted") return empty(409);
  return json({ token: r.token });
}
