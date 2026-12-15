import type { Env } from "./env";
import { json } from "./http";

const DEFAULT_QUOTA_BYTES = 524_288_000;

const DEFAULT_SHARE_TTL_MS = 7 * 24 * 3600_000;

/** An unset, empty or whitespace-only var is the default (the Deploy button leaves blanks). */
function numberVar(v: string | undefined, fallback: number): number {
  if (v === undefined || v.trim() === "") return fallback;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export const quotaBytes = (env: Env): number => numberVar(env.QUOTA_BYTES, DEFAULT_QUOTA_BYTES);
export const shareTtlMs = (env: Env): number => numberVar(env.SHARE_TTL_MS, DEFAULT_SHARE_TTL_MS);

/** PROTOCOL §4: 413 with the remaining bytes in a header and the figures in the body. */
export function quotaRefusal(used: number, max: number): Response {
  return json({ error: "quota_exceeded", usedBytes: used, maxBytes: max }, 413, {
    "X-Cellar-Quota-Bytes": String(Math.max(0, max - used)),
  });
}

/** Everything a household stores that counts against its quota: records, blobs and shares. */
export async function householdUsage(env: Env, space: string): Promise<number> {
  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  return (await hh.storedBytes()) + (await reg.shareBytes(space));
}
