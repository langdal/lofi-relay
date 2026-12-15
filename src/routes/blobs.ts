import { prepay } from "../calls";
import type { Env } from "../env";
import { bearerToken, clientIp, empty, readBody, tooMany, wellFormedToken } from "../http";
import { blobQuotaBytes, quotaRefusal } from "../quota";

const BLOB_ID = /^[0-9a-f]{64}$/;
const PREFIX = "/blobs/";

/** Routes of PROTOCOL §4 (blobs). Returns null when the path is not one of them. */
export async function handleBlobs(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (!pathname.startsWith(PREFIX)) return null;
  const m = req.method;
  if (m !== "GET" && m !== "HEAD" && m !== "PUT") return empty(404);

  // Shapes first: a token this relay never issued (401) or a malformed id (400) costs no Durable Object call.
  const token = bearerToken(req);
  if (!wellFormedToken(token)) return empty(401);
  const id = pathname.slice(PREFIX.length);
  if (!BLOB_ID.test(id)) return empty(400);

  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  // The /blobs bucket (429) comes before the token (401), as before the calls were merged.
  // Calls on success: this one, the Household's, and for a PUT the rows count.
  const auth = await reg.access({
    token,
    ip: clientIp(req),
    limit: { key: "/blobs", max: 600 },
    bucket: null,
    shareBytes: m === "PUT",
    calls: prepay(env, m === "PUT" ? 3 : 2),
  });
  if (auth.kind === "limited") return tooMany(auth.retryAfterMs);
  if (auth.kind !== "ok") return empty(401);

  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(auth.space));

  if (m === "HEAD") return empty((await hh.hasBlob(id)) ? 200 : 404);
  if (m === "GET") {
    const bytes = await hh.getBlob(id);
    if (!bytes) return empty(404);
    return new Response(bytes, { headers: { "Cache-Control": "private, max-age=31536000, immutable" } });
  }

  const body = await readBody(req);
  if (body === "too-large") return empty(413);
  // Quota: blobs (counted in the Household, with the write) plus shares (from `access`).
  // Blobs stop 5% short of the quota, which stays for records (quota.ts).
  const max = blobQuotaBytes(env);
  const r = await hh.putBlob(id, body, { otherBytes: auth.shareBytes ?? 0, max });
  if (typeof r === "object") return quotaRefusal(r.overQuota, max);
  await reg.count("rows", Math.ceil(body.byteLength / 1_048_576) + 2);
  return empty(204);
}
