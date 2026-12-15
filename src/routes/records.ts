import { prepay } from "../calls";
import type { Env } from "../env";
import { bearerToken, clientIp, empty, json, readBody, tooMany, wellFormedToken } from "../http";
import { quotaBytes, quotaRefusal } from "../quota";

const RECORD_ID = /^[A-Za-z0-9_-]{43}$/;
const PREFIX = "/crypt/records";

/** Routes of PROTOCOL §2 (sealed records). Returns null when the path is not one of them. */
export async function handleRecords(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  const m = req.method;
  const isList = pathname === PREFIX;
  const isOne = pathname.startsWith(`${PREFIX}/`);
  if (!((isList && m === "GET") || (isOne && (m === "GET" || m === "PUT")))) return null;

  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  // Shapes first: a token this relay never issued (401) or a malformed id (400) costs no Durable Object call.
  const token = bearerToken(req);
  if (!wellFormedToken(token)) return empty(401);
  const id = pathname.slice(PREFIX.length + 1);
  if (isOne && !RECORD_ID.test(id)) return empty(400);
  const isPut = m === "PUT";
  // Calls on success: this one, the Household's read or write, and for a PUT the rows count.
  // Every household row on this relay is encrypted; no row means no encrypted space (409).
  // A dedicated /crypt bucket (429, like /blobs), not the 60/min authenticate bucket (401): one launch
  // of a few dozen wines is ~35 requests, a household's phones share an address, and a 401 here made
  // the app take the relay for empty and stop pushing until its next start.
  const a = await reg.access({
    token,
    ip: clientIp(req),
    limit: { key: "/crypt", max: 600 },
    bucket: null,
    household: true,
    touch: isPut,
    shareBytes: isPut,
    calls: prepay(env, isPut ? 3 : 2),
  });
  if (a.kind === "limited") return tooMany(a.retryAfterMs);
  if (a.kind === "no-household") return empty(409);
  if (a.kind !== "ok") return empty(401);
  const { space } = a;

  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
  if (isList) return json({ records: await hh.listRecords() });

  if (m === "GET") {
    const rec = await hh.getRecord(id);
    if (!rec) return empty(404);
    return new Response(rec.bytes, {
      headers: {
        "Content-Type": "application/octet-stream",
        ETag: String(rec.version),
        "Cache-Control": "no-store, no-transform",
      },
    });
  }

  // PUT: absent If-Match means "create"; otherwise Number(header) must be an integer (Node's quirks included).
  const header = req.headers.get("If-Match");
  let ifMatch: number | null = null;
  if (header !== null) {
    ifMatch = Number(header);
    if (!Number.isInteger(ifMatch)) return empty(400);
  }
  const body = await readBody(req);
  if (body === "too-large") return empty(413);
  // Quota: the full quota (blobs and shares stop at 95%, so records keep syncing); records and blobs (counted in the Household, with the write) plus shares (from `access`).
  const max = quotaBytes(env);
  const r = await hh.putRecord(id, body, ifMatch, { otherBytes: a.shareBytes ?? 0, max }); // rings the bell on success
  if ("overQuota" in r) return quotaRefusal(r.overQuota, max);
  if (!r.ok) return json({ version: r.version }, 412);
  await reg.count("rows", Math.ceil(body.byteLength / 1_048_576) + 2);
  return json({ version: r.version });
}
