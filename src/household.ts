import { DurableObject } from "cloudflare:workers";
import { readChunks, writeChunks } from "./chunks";
import type { Env } from "./env";

export class Household extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, version INTEGER NOT NULL, size INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS record_chunks (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq));
    `);
  }

  listRecords(): { id: string; version: number }[] {
    return this.ctx.storage.sql.exec("SELECT id, version FROM records").toArray() as { id: string; version: number }[];
  }

  getRecord(id: string): { bytes: Uint8Array; version: number } | null {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      const row = sql.exec("SELECT version FROM records WHERE id = ?", id).toArray()[0] as { version: number } | undefined;
      if (!row) return null;
      return { bytes: readChunks(sql, "record_chunks", id) ?? new Uint8Array(0), version: row.version };
    });
  }

  /** PROTOCOL §2.3: `ifMatch` null means "create"; a missing record is at version 0. */
  putRecord(id: string, bytes: Uint8Array, ifMatch: number | null): { ok: boolean; version: number } {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      const row = sql.exec("SELECT version FROM records WHERE id = ?", id).toArray()[0] as { version: number } | undefined;
      const current = row?.version ?? 0;
      if (current !== (ifMatch ?? 0)) return { ok: false, version: current };
      const version = current + 1;
      writeChunks(sql, "record_chunks", id, bytes);
      sql.exec(
        "INSERT INTO records (id, version, size) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET version = excluded.version, size = excluded.size",
        id,
        version,
        bytes.byteLength,
      );
      return { ok: true, version };
    });
  }

  recordBytes(): number {
    return (this.ctx.storage.sql.exec("SELECT COALESCE(SUM(size), 0) AS n FROM records").one() as { n: number }).n;
  }
}
