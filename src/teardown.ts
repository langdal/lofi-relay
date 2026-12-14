import type { Env } from "./env";

/**
 * PROTOCOL §7. Contents first, credentials last: a crash leaves tokens that still
 * authenticate and a ballot that is still ripe, so running it again finishes the job.
 */
export async function executeTeardown(env: Env, space: string): Promise<void> {
  const reg = env.REGISTRY.get(env.REGISTRY.idFromName("global"));
  await env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space)).wipe();
  for (const id of await reg.sharesOf(space)) await env.SHARE.get(env.SHARE.idFromName(id)).wipe();
  await reg.deleteHousehold(space);
}
