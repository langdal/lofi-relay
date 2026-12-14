import { sha256Hex, timingSafeEqualHex } from "../crypto";
import type { Env } from "../env";
import { bearerToken, clientIp, empty, json, readBody, tooMany } from "../http";
import { executeTeardown } from "../teardown";
import type { AuthResult, Registry } from "../registry";

const HOUSEHOLD_CODE_TTL_MS = 7 * 24 * 3600_000;

type Stub = DurableObjectStub<Registry>;
type Parsed = { body: Record<string, unknown> } | { response: Response };

async function parse(req: Request): Promise<Parsed> {
  const raw = await readBody(req);
  if (raw === "too-large") return { response: empty(413) };
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(raw));
    return { body: v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {} };
  } catch {
    return { body: {} };
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** Token from the header, checked by the registry; a failure is the response to return. */
export async function authed(req: Request, reg: Stub, bucket: string | null): Promise<{ ok: Extract<AuthResult, { kind: "ok" }> } | { response: Response }> {
  const token = bearerToken(req);
  if (token === null) return { response: empty(401) };
  const r = await reg.authenticate(token, clientIp(req), bucket);
  if (r.kind === "ok") return { ok: r };
  return { response: r.kind === "limited" ? tooMany(r.retryAfterMs) : empty(401) };
}

export async function limited(reg: Stub, req: Request, tag: string, max: number): Promise<Response | null> {
  const l = await reg.limit(`${clientIp(req)}:${tag}`, max, 60_000);
  return l.ok ? null : tooMany(l.retryAfterMs);
}

/** Routes of PROTOCOL §6 (credentials). Returns null when the path is not one of them. */
export async function handleMembership(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  const reg: Stub = env.REGISTRY.get(env.REGISTRY.idFromName("global"));

  if (m === "POST" && pathname === "/bootstrap") {
    const hit = await limited(reg, req, "setup-secret", 5);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.bootstrap(str(p.body.secret), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined);
    return joinResponse(r);
  }

  if (m === "POST" && pathname === "/household-invite") {
    const hit = await limited(reg, req, "setup-secret", 5);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const [a, b] = await Promise.all([sha256Hex(str(p.body.secret)), sha256Hex(env.SETUP_CODE)]);
    if (!timingSafeEqualHex(a, b)) return empty(401);
    return json({ code: (await reg.mintHouseholdCode(HOUSEHOLD_CODE_TTL_MS)).code });
  }

  if (m === "POST" && pathname === "/household-invite/redeem") {
    const hit = await limited(reg, req, "/household-invite/redeem", 10);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    return joinResponse(
      await reg.redeemHouseholdCode(str(p.body.code), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined),
    );
  }

  if (m === "POST" && pathname === "/invite") {
    const a = await authed(req, reg, "/invite");
    if ("response" in a) return a.response;
    const code = await reg.mintInvite(a.ok.space);
    return code === null ? empty(409) : json({ code });
  }

  if (m === "POST" && pathname === "/invite/redeem") {
    const hit = await limited(reg, req, "/invite/redeem", 10);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.redeemInvite(str(p.body.code));
    if (r === "teardown") return empty(409);
    return r ? json(r) : empty(401);
  }

  if (m === "POST" && pathname === "/revoke") {
    const a = await authed(req, reg, "/revoke");
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    if (!(await reg.revoke(a.ok.space, str(p.body.id)))) return empty(404);
    if (await reg.isRipe(a.ok.space)) await executeTeardown(env, a.ok.space);
    return json({});
  }

  if (m === "POST" && pathname === "/leave") {
    const a = await authed(req, reg, "/leave");
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    await reg.leave(bearerToken(req)!);
    if (await reg.isRipe(a.ok.space)) await executeTeardown(env, a.ok.space);
    return empty(204);
  }

  if ((pathname === "/teardown" && (m === "POST" || m === "DELETE")) || (pathname === "/teardown/accept" && m === "POST")) {
    const a = await authed(req, reg, "/teardown");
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
    const a = await authed(req, reg, "/devices");
    if ("response" in a) return a.response;
    return json({ devices: await reg.devices(a.ok.space) });
  }

  if (m === "GET" && pathname === "/me") {
    const hit = await limited(reg, req, "/me", 60);
    if (hit) return hit;
    const a = await authed(req, reg, null);
    if ("response" in a) return a.response;
    const me = await reg.me(a.ok.deviceId, a.ok.space);
    return me ? json(me) : empty(401);
  }

  return null;
}

function joinResponse(r: Awaited<ReturnType<Stub["bootstrap"]>>): Response {
  if (r === "unauthorized") return empty(401);
  if (r === "not-encrypted") return empty(409);
  return json({ token: r.token });
}
