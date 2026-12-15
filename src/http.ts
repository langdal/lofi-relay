export const MAX_BODY_BYTES = 28 * 1024 * 1024;

export function json(body: unknown, status = 200, headers?: HeadersInit): Response {
  const h = new Headers(headers);
  h.set("Content-Type", "application/json");
  return new Response(JSON.stringify(body), { status, headers: h });
}

export function empty(status: number, headers?: HeadersInit): Response {
  return new Response(null, { status, headers });
}

/** Reads the whole body, counting streamed bytes so a lying or missing Content-Length is still capped. */
export async function readBody(req: Request, cap = MAX_BODY_BYTES): Promise<Uint8Array | "too-large"> {
  const declared = Number(req.headers.get("Content-Length"));
  if (Number.isFinite(declared) && declared > cap) return "too-large";
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      await reader.cancel();
      return "too-large";
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/**
 * The rate-limit key for the client's address. IPv4 as it comes; IPv6 by its /64, because one host
 * is usually handed a whole /64 and could otherwise take a fresh bucket per address. Anything that
 * does not parse (IPv4-mapped forms included) is used unchanged.
 */
export function clientIp(req: Request): string {
  const addr = req.headers.get("CF-Connecting-IP") ?? "unknown";
  return ipv6Prefix64(addr) ?? addr;
}

/** `a:b:c:d::/64` for a plain IPv6 address (hextets lowercased, leading zeros dropped), else null. */
function ipv6Prefix64(addr: string): string | null {
  if (!addr.includes(":") || addr.includes(".")) return null;
  const halves = addr.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  let groups = head;
  if (halves.length === 2) {
    const tail = halves[1] ? halves[1].split(":") : [];
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = [...head, ...Array<string>(fill).fill("0"), ...tail];
  }
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return `${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}

/** Every token this relay issues: 32 random bytes as 43 unpadded base64url characters (crypto.ts randomToken). */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

/** True for a token this relay could have issued. Anything else is refused (401) before any Durable Object call. */
export function wellFormedToken(token: string | null): token is string {
  return token !== null && TOKEN_SHAPE.test(token);
}

/** `Authorization: Bearer <token>`: exact scheme, split on the first space only, token untrimmed (PROTOCOL §0.1). */
export function bearerToken(req: Request): string | null {
  const h = req.headers.get("Authorization");
  if (!h) return null;
  const i = h.indexOf(" ");
  if (i < 0 || h.slice(0, i) !== "Bearer") return null;
  return h.slice(i + 1);
}

/** 429 with Retry-After: ceil(ms/1000), empty body. */
export function tooMany(retryAfterMs: number): Response {
  return empty(429, { "Retry-After": String(Math.max(1, Math.ceil(retryAfterMs / 1000))) });
}
