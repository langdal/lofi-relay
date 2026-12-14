import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { CHUNK, deleteChunks, readChunks, writeChunks } from "../src/chunks";

function rnd(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

describe("chunks", () => {
  it("round-trips 0 bytes, 1 byte, exactly 1 MiB and 2.5 MiB, then deletes", async () => {
    const stub = env.HOUSEHOLD.get(env.HOUSEHOLD.idFromName(crypto.randomUUID()));
    await runInDurableObject(stub, (_i, state) => {
      const sql = state.storage.sql;
      sql.exec("CREATE TABLE t (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq))");
      expect(CHUNK).toBe(1_048_576);
      expect(readChunks(sql, "t", "missing")).toBeNull();
      for (const size of [0, 1, CHUNK, 2.5 * CHUNK]) {
        const bytes = rnd(size);
        writeChunks(sql, "t", "k", bytes);
        const back = readChunks(sql, "t", "k");
        expect(back).not.toBeNull();
        expect(back!.byteLength).toBe(size);
        expect(Buffer.from(back!).equals(Buffer.from(bytes))).toBe(true);
      }
      // overwriting a big value with a small one leaves no stale chunks
      writeChunks(sql, "t", "k", rnd(1));
      expect(sql.exec("SELECT count(*) AS c FROM t WHERE key='k'").one().c).toBe(1);
      deleteChunks(sql, "t", "k");
      expect(readChunks(sql, "t", "k")).toBeNull();
    });
  });
});
