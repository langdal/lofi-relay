import pkg from "../package.json";
import { preflight, withCors } from "./cors";
import type { Env } from "./env";
import { empty, json, MAX_BODY_BYTES } from "./http";
import { handleMembership } from "./routes/membership";
import { handleRecords } from "./routes/records";

export { Household } from "./household";
export { Registry } from "./registry";
export { Share } from "./share";

async function route(req: Request, env: Env): Promise<Response> {
  const { pathname } = new URL(req.url);
  if (req.method === "GET" && pathname === "/relay-info") {
    return json({ relay: "lofi-relay", version: pkg.version, encryptedOnly: true, recoveryClaim: true });
  }
  return (await handleMembership(req, env)) ?? (await handleRecords(req, env)) ?? empty(404);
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
    return finish(await route(req, env));
  },
} satisfies ExportedHandler<Env>;
