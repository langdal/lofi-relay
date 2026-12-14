import type { Env } from "../env";
import { empty, json, readBody } from "../http";
import { authed } from "./membership";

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
  const a = await authed(req, reg, "/crypt");
  if ("response" in a) return a.response;
  const { space } = a.ok;
  // Every household row on this relay is encrypted; no row means no encrypted space.
  if (!(await reg.household(space))) return empty(409);

  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
  if (isList) return json({ records: await hh.listRecords() });

  const id = pathname.slice(PREFIX.length + 1);
  if (!RECORD_ID.test(id)) return empty(400);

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
  const r = await hh.putRecord(id, body, ifMatch);
  if (!r.ok) return json({ version: r.version }, 412);
  await hh.ring(id, r.version);
  await reg.count("rows", Math.ceil(body.byteLength / 1_048_576) + 2);
  await reg.touch(space);
  return json({ version: r.version });
}
