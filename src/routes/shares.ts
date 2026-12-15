import type { Env } from "../env";
import { empty, json, readBody } from "../http";
import { blobQuotaBytes, quotaRefusal, shareTtlMs } from "../quota";
import { authed } from "./membership";

const SHARE_ID = /^[A-Za-z0-9_-]{32,64}$/;
const BLOB_NAME = /^[0-9a-f]{64}$/;
const octets = (b: Uint8Array) => new Response(b, { headers: { "Content-Type": "application/octet-stream" } });

/** Routes of PROTOCOL §5 (shares). Returns null when the path is not one of them. */
export async function handleShares(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (pathname !== "/shares" && !pathname.startsWith("/shares/")) return null;
  const m = req.method;
  // Exactly /shares, /shares/:id, /shares/:id/ack and /shares/:id/blobs/:hash; any other shape is 404.
  const parts = pathname === "/shares" ? [] : pathname.slice("/shares/".length).split("/");
  const shaped =
    parts.length === 0 ||
    (parts.length === 1 && parts[0] !== "") ||
    (parts.length === 2 && parts[0] !== "" && parts[1] === "ack") ||
    (parts.length === 3 && parts[0] !== "" && parts[1] === "blobs" && parts[2] !== "");
  if (!shaped) return empty(404);
  const [id, section, blobName] = parts;
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  const shareOf = (sid: string) => env.SHARE.get(env.SHARE.idFromName(sid));

  if (m === "POST" && pathname === "/shares") {
    // Calls: this one, createShare, the Share's init.
    const a = await authed(req, env, reg, "/shares", 3);
    if ("response" in a) return a.response;
    const sid = await reg.createShare(a.ok.space);
    if (sid === null) return empty(409);
    await shareOf(sid).init(a.ok.space, shareTtlMs(env), sid);
    return json({ id: sid }, 201);
  }

  // Public reads never consume; a badly shaped or unregistered id never reaches a Share object.
  if (m === "GET" && id && section !== "ack") {
    if (!SHARE_ID.test(id) || (section && !BLOB_NAME.test(blobName!)) || (await reg.shareOwner(id)) === null) return empty(404);
    const bytes = section ? await shareOf(id).getBlob(blobName!) : await shareOf(id).getPayload();
    return bytes ? octets(bytes) : empty(404);
  }

  // Always 204: the ack may be retried and "already gone" is the outcome it wanted.
  if (m === "POST" && id && section === "ack") {
    if (SHARE_ID.test(id) && (await reg.shareOwner(id)) !== null) {
      await reg.dropShare(id);
      await shareOf(id).wipe();
    }
    return empty(204);
  }

  if (m === "PUT" && id && section !== "ack") {
    if (!SHARE_ID.test(id)) return empty(404);
    // Calls: this one, shareOwner, storedBytes, reserveShareBytes, the Share's write, the rows count.
    const a = await authed(req, env, reg, "/shares", 6);
    if ("response" in a) return a.response;
    if ((await reg.shareOwner(id)) !== a.ok.space) return empty(404);
    const body = await readBody(req);
    if (body === "too-large") return empty(413);
    // Counted even when the write overwrites, as the Node relay does. A blob or record PUT running
    // at the same moment is not part of this reservation: together they may pass the quota by at most one request's bytes.
    // Shares stop 5% short of the quota, as blobs do; the rest is for records.
    const max = blobQuotaBytes(env);
    const householdBytes = await env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(a.ok.space)).storedBytes();
    const r = await reg.reserveShareBytes(a.ok.space, id, body.byteLength, max, householdBytes);
    if (!r.ok) return "gone" in r ? empty(404) : quotaRefusal(r.used, max);
    let stored: boolean;
    try {
      if (section === "blobs") {
        if (!BLOB_NAME.test(blobName!)) {
          await reg.releaseShareBytes(id, body.byteLength);
          return empty(400);
        }
        stored = await shareOf(id).putBlob(blobName!, body);
      } else {
        stored = await shareOf(id).putPayload(body);
      }
    } catch (e) {
      await reg.releaseShareBytes(id, body.byteLength);
      throw e;
    }
    // Acked or torn down after the reservation: the Share refused the write.
    if (!stored) {
      await reg.releaseShareBytes(id, body.byteLength);
      return empty(404);
    }
    await reg.count("rows", Math.ceil(body.byteLength / 1_048_576) + 2);
    return empty(204);
  }

  return empty(404);
}
