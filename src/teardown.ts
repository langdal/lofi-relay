import { registryOf, type Env } from "./env";

/**
 * PROTOCOL §7. Contents first, credentials last: a crash leaves tokens that still
 * authenticate and a ballot that is still ripe, so running it again finishes the job.
 */
export async function executeTeardown(env: Env, space: string): Promise<void> {
  const reg = registryOf(env);
  const hh = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(space));
  await hh.wipe();
  // Each share's row goes right after its wipe, so a retry after a partial run carries on where it stopped.
  for (const id of await reg.sharesOf(space)) {
    await env.SHARE.get(env.SHARE.idFromName(id)).wipe();
    await reg.dropShare(id);
  }
  await reg.deleteHousehold(space);
  // Tokens worked until the line above: a write that slipped in after the first wipe must not survive.
  await hh.wipe();
}

/** Runs the teardown when every device has accepted (or none is left to). True if it ran. */
export async function teardownIfRipe(env: Env, space: string): Promise<boolean> {
  if (!(await registryOf(env).isRipe(space))) return false;
  await executeTeardown(env, space);
  return true;
}
