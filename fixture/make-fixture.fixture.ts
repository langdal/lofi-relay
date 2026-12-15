// Not part of `npm test` (the name does not match *.test.ts). Run through scripts/make-fixture.sh:
// it seeds a household through the real routes and exports it through the real /admin export path
// (src/admin/export.ts), then prints the tar as base64 for the script to write to disk — the workers
// pool has no filesystem. The tar is the contract the home-collection Node relay's importer consumes.
import { SELF } from "cloudflare:test";
import { it } from "vitest";
import { attach, ip, SETUP } from "../test/helpers";

const put = (token: string, path: string, body: Uint8Array, extra: Record<string, string> = {}) =>
  SELF.fetch(`https://relay.test${path}`, { method: "PUT", body, headers: { Authorization: `Bearer ${token}`, "CF-Connecting-IP": ip(), ...extra } });

it("exports the fixture household", async () => {
  const a = await attach("fixture-household-1", "prepper");
  const r1 = "A".repeat(43);
  const r2 = "B".repeat(42) + "-";
  await put(a.token, `/crypt/records/${r1}`, new TextEncoder().encode("sealed-record-one"));
  await put(a.token, `/crypt/records/${r1}`, new TextEncoder().encode("sealed-record-two"), { "If-Match": "1" });
  await put(a.token, `/crypt/records/${r1}`, new TextEncoder().encode("sealed-record-three"), { "If-Match": "2" }); // version 3
  await put(a.token, `/crypt/records/${r2}`, new Uint8Array(700).fill(120));
  await put(a.token, `/blobs/${"ab".repeat(32)}`, new TextEncoder().encode("sealed-blob-bytes"));
  const res = await SELF.fetch(`https://relay.test/admin/api/households/${a.space}/export`, {
    headers: { "X-Setup-Code": SETUP, "CF-Connecting-IP": ip() },
  });
  if (res.status !== 200) throw new Error(`export answered ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  console.log(`FIXTURE_BASE64:${btoa(bin)}:END`);
});
