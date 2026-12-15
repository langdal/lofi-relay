import { base64urlToBytes, sha256Base64url } from "../crypto";
import type { Env } from "../env";
import { empty, json, readBody } from "../http";
import { authed, limited } from "./membership";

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

/** A 32-byte value as 43 unpadded base64url characters, or null. */
function keyBytes(v: unknown): Uint8Array | null {
  if (typeof v !== "string" || v.length !== 43) return null;
  const b = base64urlToBytes(v);
  return b !== null && b.length === 32 ? b : null;
}

/** Recovery (PROTOCOL addendum, Task 8) and `/capabilities` (PROTOCOL §8, encrypted-only). */
export async function handleRecovery(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));

  if (m === "PUT" && pathname === "/recovery/verifier") {
    const a = await authed(req, env, reg, "/recovery", 2);
    if ("response" in a) return a.response;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const { verifier, current } = p.body;
    // A verifier is a SHA-256 digest: 32 bytes, 43 chars, same shape as a key.
    if (keyBytes(verifier) === null || (current !== undefined && keyBytes(current) === null)) return empty(400);
    const status = await reg.setVerifier(a.ok.space, verifier as string, current as string | undefined);
    return status === 204 ? empty(204) : json({}, status === 409 ? 409 : status);
  }

  if (m === "POST" && pathname === "/recovery/claim") {
    const hit = await limited(env, reg, req, "/recovery/claim", 5, 2);
    if (hit) return hit;
    const p = await parse(req);
    if ("response" in p) return p.response;
    const key = keyBytes(p.body.key);
    if (key === null) return empty(400);
    const r = await reg.claim(await sha256Base64url(key));
    if (r === "no-match") return empty(401);
    if (r === "teardown") return empty(409);
    return json(r);
  }

  if (m === "GET" && pathname === "/capabilities") {
    const a = await authed(req, env, reg, null, 1);
    if ("response" in a) return a.response;
    return json({ aiReview: false, aiLabelRead: false, aiIdentityRead: false, aiRecipeRead: false, encryptedOnly: true, recoveryClaim: true });
  }

  return null;
}
