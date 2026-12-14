import { handleAdminApi } from "./admin/api";
import { adminPage } from "./admin/page";
import { handlePasskeys } from "./admin/passkeys";
import pkg from "../package.json";
import { preflight, withCors } from "./cors";
import type { Env } from "./env";
import { empty, json, MAX_BODY_BYTES } from "./http";
import { handleBell } from "./routes/bell";
import { handleBlobs } from "./routes/blobs";
import { handleMembership } from "./routes/membership";
import { handleRecovery } from "./routes/recovery";
import { handleRecords } from "./routes/records";
import { handleShares } from "./routes/shares";

export { Household } from "./household";
export { Registry } from "./registry";
export { Share } from "./share";

async function route(req: Request, env: Env): Promise<Response> {
  const { pathname } = new URL(req.url);
  if (req.method === "GET" && pathname === "/relay-info") {
    return json({ relay: "lofi-relay", version: pkg.version, encryptedOnly: true, recoveryClaim: true });
  }
  if (req.method === "GET" && (pathname === "/admin" || pathname === "/admin/")) return adminPage();
  return (await handlePasskeys(req, env)) ?? (await handleAdminApi(req, env)) ?? (await handleBell(req, env)) ?? (await handleMembership(req, env)) ?? (await handleRecovery(req, env)) ?? (await handleRecords(req, env)) ?? (await handleBlobs(req, env)) ?? (await handleShares(req, env)) ?? empty(404);
}

export default {
  async fetch(req: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    const { pathname } = new URL(req.url);
    // Admin routes are same-origin only: no CORS headers, no preflight.
    const cors = !(pathname === "/admin" || pathname.startsWith("/admin/"));
    const finish = (res: Response) => (cors ? withCors(req, res, env) : res);

    if (cors && req.method === "OPTIONS") return preflight(req, env);

    if (req.method !== "GET" && req.method !== "HEAD") {
      const declared = Number(req.headers.get("Content-Length"));
      if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return finish(empty(413));
    }
    let res: Response;
    try {
      res = await route(req, env);
    } catch {
      // PROTOCOL 0.4: a thrown error is a 500 with an empty body (and the usual CORS headers).
      res = empty(500);
    }
    // A 101 carries the socket; rebuilding it for CORS would drop it (and browsers send no CORS preflight for WebSockets).
    return res.status === 101 ? res : finish(res);
  },
} satisfies ExportedHandler<Env>;
