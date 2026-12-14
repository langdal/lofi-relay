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

export function clientIp(req: Request): string {
  return req.headers.get("CF-Connecting-IP") ?? "unknown";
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
