import { expect } from "vitest";
import { SELF } from "cloudflare:test";

export const SETUP = "test-setup-code-long";
let n = 0;
export const ip = () => `10.1.${Math.floor(++n / 250)}.${n % 250}`;

export function post(path: string, body: unknown, headers: Record<string, string> = {}) {
  return SELF.fetch(`https://relay.test${path}`, {
    method: "POST",
    headers: { "CF-Connecting-IP": ip(), ...headers },
    body: JSON.stringify(body),
  });
}

/** Creates a household through the real routes; returns its space and device token. */
export async function attach(space = crypto.randomUUID(), app = "prepper") {
  const mint = await post("/household-invite", { secret: SETUP });
  expect(mint.status).toBe(200);
  const code = ((await mint.json()) as { code: string }).code;
  const res = await post("/bootstrap", { secret: code, cellar: space, encrypted: true, app });
  expect(res.status).toBe(200);
  return { space, token: ((await res.json()) as { token: string }).token };
}
