import { prepay } from "../calls";
import { registryOf, type Env } from "../env";
import { bearerToken, clientIp, empty, readBody, tooMany, wellFormedToken } from "../http";
import type { AccessResult } from "../registry";

export type Parsed = { body: Record<string, unknown> } | { response: Response };

/** The JSON routes' bodies are a few short strings; nothing larger is read into memory. */
const MAX_JSON_BODY = 16 * 1024;

/** The JSON object body (anything else reads as `{}`), or the 413 for one over MAX_JSON_BODY. */
export async function parse(req: Request): Promise<Parsed> {
  const raw = await readBody(req, MAX_JSON_BODY);
  if (raw === "too-large") return { response: empty(413) };
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(raw));
    return { body: v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {} };
  } catch {
    return { body: {} };
  }
}

/**
 * Token from the header, checked by the registry; a failure is the response to return.
 * `bucket`: the 401 bucket's tag, or null. `calls`: the request's Durable Object calls on success, this one included (calls.ts).
 */
export async function authed(
  req: Request,
  env: Env,
  bucket: string | null,
  calls: number,
): Promise<{ ok: Extract<AccessResult, { kind: "ok" }> } | { response: Response }> {
  const token = bearerToken(req);
  if (!wellFormedToken(token)) return { response: empty(401) };
  const r = await registryOf(env).access({ token, ip: clientIp(req), bucket, calls: prepay(env, calls) });
  return r.kind === "ok" ? { ok: r } : { response: empty(401) };
}

/** A dedicated per-address bucket of `max` per minute (429). `calls` as for `authed`. */
export async function limited(req: Request, env: Env, tag: string, max: number, calls = 1): Promise<Response | null> {
  const l = await registryOf(env).limit(clientIp(req), tag, max, prepay(env, calls));
  return l.ok ? null : tooMany(l.retryAfterMs);
}
