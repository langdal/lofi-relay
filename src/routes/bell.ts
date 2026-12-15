import { prepay } from "../calls";
import type { Env } from "../env";
import { clientIp, empty, wellFormedToken } from "../http";

const ENTRY = /^([a-z][a-z0-9-]*)\.token\.(.+)$/;

/** PROTOCOL §3: the first offered subprotocol entry shaped `<app>.token.<token>`. */
export function parseBellProtocol(header: string | null): { entry: string; app: string; token: string } | null {
  if (header === null) return null;
  for (const raw of header.split(",")) {
    const entry = raw.trim();
    const m = ENTRY.exec(entry);
    if (m) return { entry, app: m[1], token: m[2] };
  }
  return null;
}

/** `GET /crypt/ws`. Returns null when the path is not the bell's. */
export async function handleBell(req: Request, env: Env): Promise<Response | null> {
  if (new URL(req.url).pathname !== "/crypt/ws") return null;
  if (req.method !== "GET" || req.headers.get("Upgrade")?.toLowerCase() !== "websocket") return empty(426);

  const p = parseBellProtocol(req.headers.get("Sec-WebSocket-Protocol"));
  if (!p || !wellFormedToken(p.token)) return empty(401);
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  // Calls on success: this one and the Household's upgrade.
  const auth = await reg.access({ token: p.token, ip: clientIp(req), bucket: null, household: true, app: p.app, calls: prepay(env, 2) });
  if (auth.kind === "no-household") return empty(409);
  if (auth.kind !== "ok") return empty(401);

  const res = await env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(auth.space)).fetch(req);
  if (res.status !== 101) return res;
  // Rebuilding keeps `webSocket`; the header is the one the browser requires back.
  const headers = new Headers(res.headers);
  headers.set("Sec-WebSocket-Protocol", p.entry);
  return new Response(null, { status: 101, webSocket: res.webSocket, headers });
}
