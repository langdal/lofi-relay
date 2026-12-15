import type { Env } from "./env";

/**
 * Every Durable Object call one Worker request makes. Cloudflare bills each stub call as a
 * Durable Object request, so the usage estimate counts calls, not app requests.
 *
 * The request's first Registry call (`access`, `authenticate` or `limit`) is told how many calls
 * the route makes on its success path and counts them all at once (`prepay`). Whatever a route
 * makes beyond that (a teardown's shares, the admin list's households) is reported by the Worker
 * once the route returns, in one more Registry call that counts itself too. A route refused early
 * may have prepaid a call or two it never made: the estimate errs high, never low.
 */
export class CallTally {
  made = 0;
  paid = 0;
}

function countedStub<T extends object>(stub: T, tally: CallTally): T {
  return new Proxy(stub, {
    get(t, p) {
      const v = Reflect.get(t, p);
      if (p === "then" || typeof v !== "function") return v;
      return (...args: unknown[]) => {
        tally.made++;
        // Not `v.apply(...)`: on an RPC stub, `apply` is itself a remote method name.
        return (t as Record<string | symbol, (...a: unknown[]) => unknown>)[p]!(...args);
      };
    },
  });
}

function countedNamespace<N extends object>(ns: N, tally: CallTally): N {
  return new Proxy(ns, {
    get(t, p) {
      const v = Reflect.get(t, p);
      if (p === "get") return (...a: unknown[]) => countedStub((t as unknown as { get: (...x: unknown[]) => object }).get(...a), tally);
      return typeof v === "function" ? v.bind(t) : v;
    },
  });
}

/** `env` with every stub call tallied; `uncounted(env)` gives the original back. */
export function countingEnv(env: Env, tally: CallTally): Env {
  return {
    ...env,
    REGISTRY: countedNamespace(env.REGISTRY, tally),
    HOUSEHOLD: countedNamespace(env.HOUSEHOLD, tally),
    SHARE: countedNamespace(env.SHARE, tally),
    CALLS: tally,
    UNCOUNTED: env,
  };
}

/** The env whose calls are not tallied: for work that outlives the request and counts itself (the export). */
export const uncounted = (env: Env): Env => env.UNCOUNTED ?? env;

/** Declares `n` calls (the Registry call this goes into included) for the Registry to count at once. */
export function prepay(env: Env, n: number): number {
  if (env.CALLS) env.CALLS.paid += n;
  return n;
}
