import { prepay } from "../calls";
import { sha256Hex, timingSafeEqualHex } from "../crypto";
import type { Env } from "../env";
import { clientIp, empty, tooMany } from "../http";

/** True when `input` is the setup code. An empty or unset SETUP_CODE matches nothing, not even an empty input. */
export async function setupCodeMatches(env: Env, input: string): Promise<boolean> {
  if (typeof env.SETUP_CODE !== "string" || env.SETUP_CODE.trim() === "") return false;
  const [a, b] = await Promise.all([sha256Hex(input), sha256Hex(env.SETUP_CODE)]);
  return timingSafeEqualHex(a, b);
}

/** One cookie's value from the request, or null. */
export function cookie(req: Request, name: string): string | null {
  for (const part of (req.headers.get("Cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/** "ok", or the 401 to return. Setup-code header or a live `lofi_admin` session; mutations also need `X-Admin: 1`. */
export async function adminAuth(req: Request, env: Env): Promise<"ok" | Response> {
  const code = req.headers.get("X-Setup-Code");
  if (code !== null) {
    // Guessing the setup code is the one brute-forceable door; throttle it per address.
    const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
    const l = await reg.limit(`${clientIp(req)}:admin-setup`, 30, 60_000, prepay(env, 1));
    if (!l.ok) return tooMany(l.retryAfterMs);
  }
  let ok = code !== null && (await setupCodeMatches(env, code));
  if (!ok) {
    const session = cookie(req, "lofi_admin");
    if (session) {
      const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
      ok = await reg.sessionValid(await sha256Hex(session));
    }
  }
  if (!ok) return empty(401);
  if (req.method !== "GET" && req.method !== "HEAD" && req.headers.get("X-Admin") !== "1") return empty(401);
  return "ok";
}
