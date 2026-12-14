import type { Env } from "../env";
import { bearerToken, clientIp, empty, readBody, tooMany } from "../http";
import { householdUsage, quotaBytes, quotaRefusal } from "../quota";

const BLOB_ID = /^[0-9a-f]{64}$/;
const PREFIX = "/blobs/";

/** Routes of PROTOCOL §4 (blobs). Returns null when the path is not one of them. */
export async function handleBlobs(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (!pathname.startsWith(PREFIX)) return null;
  const m = req.method;
  if (m !== "GET" && m !== "HEAD" && m !== "PUT") return empty(404);

  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  const l = await reg.limit(`${clientIp(req)}:/blobs`, 600, 60_000, false);
  if (!l.ok) return tooMany(l.retryAfterMs);
  const token = bearerToken(req);
  if (token === null) return empty(401);
  const auth = await reg.authenticate(token, clientIp(req), null);
  if (auth.kind !== "ok") return empty(401);

  const id = pathname.slice(PREFIX.length);
  if (!BLOB_ID.test(id)) return empty(400);
  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(auth.space));

  if (m === "HEAD") return empty((await hh.hasBlob(id)) ? 200 : 404);
  if (m === "GET") {
    const bytes = await hh.getBlob(id);
    if (!bytes) return empty(404);
    return new Response(bytes, { headers: { "Cache-Control": "public, max-age=31536000, immutable" } });
  }

  const body = await readBody(req);
  if (body === "too-large") return empty(413);
  // Counted even for a hash already stored, as the Node relay does.
  const used = await householdUsage(env, auth.space);
  const max = quotaBytes(env);
  if (used + body.byteLength > max) return quotaRefusal(used, max);
  await hh.putBlob(id, body);
  await reg.count("rows", Math.ceil(body.byteLength / 1_048_576) + 2);
  return empty(204);
}
