import type { Env } from "../env";
import { empty, json } from "../http";
import { executeTeardown } from "../teardown";
import { USAGE_LIMITS } from "../usage";
import { adminAuth } from "./auth";
import { exportHousehold } from "./export";

const HOUSEHOLD_CODE_TTL_MS = 7 * 24 * 3600_000;
const PREFIX = "/admin/api/";

/** A path segment decoded, or null for a malformed percent escape (the route is then 404, not a thrown 500). */
function segment(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

/** `/admin/api/*`, JSON and same-origin only. Returns null for paths outside it. */
export async function handleAdminApi(req: Request, env: Env): Promise<Response | null> {
  const { pathname } = new URL(req.url);
  if (!pathname.startsWith(PREFIX)) return null;
  const denied = await adminAuth(req, env);
  if (denied !== "ok") return denied;

  const m = req.method;
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  const bytesOf = async (id: string, sharesBytes: number) => {
    const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(id));
    return { records: await hh.recordBytes(), blobs: await hh.blobBytes(), shares: sharesBytes };
  };
  const parts = pathname.slice(PREFIX.length).split("/");

  if (m === "GET" && pathname === `${PREFIX}households`) {
    const households = [];
    for (const { sharesBytes, ...h } of await reg.adminHouseholds()) {
      households.push({ ...h, bytes: await bytesOf(h.id, sharesBytes) });
    }
    return json({ households });
  }

  if (m === "POST" && pathname === `${PREFIX}household-codes`) {
    return json(await reg.mintHouseholdCode(HOUSEHOLD_CODE_TTL_MS));
  }

  if (m === "GET" && pathname === `${PREFIX}usage`) {
    let storageBytes = 0;
    for (const h of await reg.adminHouseholds()) {
      const b = await bytesOf(h.id, h.sharesBytes);
      storageBytes += b.records + b.blobs + b.shares;
    }
    return json({ estimate: true, ...(await reg.usageToday()), limits: USAGE_LIMITS, storageBytes });
  }

  if (parts[0] === "households" && parts[1]) {
    const id = segment(parts[1]);
    if (id === null) return empty(404);
    const household = await reg.household(id);
    if (!household) return empty(404);

    if (m === "DELETE" && parts.length === 2) {
      await executeTeardown(env, id);
      return empty(204);
    }
    if (m === "DELETE" && parts.length === 3 && parts[2] === "recovery-verifier") {
      await reg.clearVerifier(id);
      return empty(204);
    }
    if (m === "DELETE" && parts.length === 4 && parts[2] === "devices") {
      const device = segment(parts[3]!);
      if (device === null || !(await reg.revoke(id, device))) return empty(404);
      if (await reg.isRipe(id)) await executeTeardown(env, id);
      return empty(204);
    }
    if (m === "GET" && parts.length === 3 && parts[2] === "export") {
      const file = `${household.app}-${id}.tar`.replace(/[^A-Za-z0-9._-]/g, "_");
      return new Response(exportHousehold(env, household), {
        headers: {
          "Content-Type": "application/x-tar",
          "Content-Disposition": `attachment; filename="${file}"`,
          "Cache-Control": "no-store",
        },
      });
    }
  }
  return empty(404);
}
