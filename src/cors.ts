import type { Env } from "./env";
import { empty } from "./http";

/** The origin to echo, or null. No ALLOWED_ORIGINS means any request Origin is echoed. */
function allowedOrigin(req: Request, env: Env): string | null {
  const origin = req.headers.get("Origin");
  if (!origin) return null;
  if (env.ALLOWED_ORIGINS === undefined || env.ALLOWED_ORIGINS.trim() === "") return origin;
  const list = env.ALLOWED_ORIGINS.split(",").map((o) => o.trim()).filter(Boolean);
  return list.includes(origin) ? origin : null;
}

function corsHeaders(origin: string): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": origin,
    Vary: "Origin",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, If-Match",
    "Access-Control-Expose-Headers": "ETag",
    "Access-Control-Max-Age": "600",
  };
}

export function preflight(req: Request, env: Env): Response {
  const origin = allowedOrigin(req, env);
  return origin ? empty(204, corsHeaders(origin)) : empty(403);
}

export function withCors(req: Request, res: Response, env: Env): Response {
  const origin = allowedOrigin(req, env);
  if (!origin) return res;
  // Responses from fetch()/DO stubs have immutable headers; rebuild.
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(corsHeaders(origin))) out.headers.set(k, v);
  return out;
}
