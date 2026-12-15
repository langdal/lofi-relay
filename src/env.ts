import type { CallTally } from "./calls";
import type { Household } from "./household";
import type { Registry } from "./registry";
import type { Share } from "./share";

export interface Env {
  REGISTRY: DurableObjectNamespace<Registry>;
  HOUSEHOLD: DurableObjectNamespace<Household>;
  SHARE: DurableObjectNamespace<Share>;
  SETUP_CODE: string;
  ALLOWED_ORIGINS?: string;
  QUOTA_BYTES?: string;
  SHARE_TTL_MS?: string;
  /** Set by the Worker per request (`countingEnv`); absent inside Durable Objects. */
  CALLS?: CallTally;
  UNCOUNTED?: Env;
}

/** The one Registry instance. */
export const registryOf = (env: Env): DurableObjectStub<Registry> => env.REGISTRY.get(env.REGISTRY.idFromName("global"));
