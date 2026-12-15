import { setupCodeMatches } from "../admin/auth";
import { prepay } from "../calls";
import { registryOf, type Env } from "../env";
import { bearerToken, clientIp, empty, json, tooMany, wellFormedToken } from "../http";
import type { JoinResult, Registry } from "../registry";
import { executeTeardown } from "../teardown";
import { authed, limited, parse } from "./guard";

type Stub = DurableObjectStub<Registry>;

const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** Routes of PROTOCOL §6 (credentials). Returns null when the path is not one of them. */
export async function handleMembership(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  const reg: Stub = registryOf(env);

  if (m === "POST" && pathname === "/bootstrap") {
    const hit = await limited(req, env, "setup-secret", 5, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.redeemHouseholdCode(str(p.body.secret), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined);
    return joinResponse(r);
  }

  if (m === "POST" && pathname === "/household-invite") {
    const hit = await limited(req, env, "setup-secret", 5, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    if (!(await setupCodeMatches(env, str(p.body.secret)))) return empty(401);
    return json({ code: (await reg.mintHouseholdCode()).code });
  }

  if (m === "POST" && pathname === "/household-invite/redeem") {
    const hit = await limited(req, env, "/household-invite/redeem", 10, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    return joinResponse(
      await reg.redeemHouseholdCode(str(p.body.code), str(p.body.cellar), p.body.encrypted === true, str(p.body.app) || undefined),
    );
  }

  if (m === "POST" && pathname === "/invite") {
    const a = await authed(req, env, "/invite", 2);
    if ("response" in a) return a.response;
    const code = await reg.mintInvite(a.ok.space);
    return code === null ? empty(409) : json({ code });
  }

  if (m === "POST" && pathname === "/invite/redeem") {
    const hit = await limited(req, env, "/invite/redeem", 10, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const r = await reg.redeemInvite(str(p.body.code));
    if (r === "teardown") return empty(409);
    return r ? json(r) : empty(401);
  }

  if (m === "POST" && pathname === "/revoke") {
    const a = await authed(req, env, "/revoke", 3);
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
    const a = await authed(req, env, "/leave", 3);
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    await reg.revoke(a.ok.space, a.ok.deviceId);
    if (await reg.isRipe(a.ok.space)) await executeTeardown(env, a.ok.space);
    return empty(204);
  }

  if ((pathname === "/teardown" && (m === "POST" || m === "DELETE")) || (pathname === "/teardown/accept" && m === "POST")) {
    const a = await authed(req, env, "/teardown", m === "DELETE" ? 2 : 3);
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
    const a = await authed(req, env, "/devices", 2);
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

function joinResponse(r: JoinResult): Response {
  if (r === "unauthorized") return empty(401);
  if (r === "not-encrypted") return empty(409);
  return json({ token: r.token });
}
