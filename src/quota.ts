import type { Env } from "./env";
import { json } from "./http";

const DEFAULT_QUOTA_BYTES = 524_288_000;

export function quotaBytes(env: Env): number {
  const n = Number(env.QUOTA_BYTES);
  return env.QUOTA_BYTES !== undefined && Number.isFinite(n) && n >= 0 ? n : DEFAULT_QUOTA_BYTES;
}

/** PROTOCOL §4: 413 with the remaining bytes in a header and the figures in the body. */
export function quotaRefusal(used: number, max: number): Response {
  return json({ error: "quota_exceeded", usedBytes: used, maxBytes: max }, 413, {
    "X-Cellar-Quota-Bytes": String(Math.max(0, max - used)),
  });
}

/** Everything a household stores that counts against its quota (records do not). Task 6 adds share bytes here. */
export async function householdUsage(env: Env, space: string): Promise<number> {
  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
  return await hh.blobBytes();
}
