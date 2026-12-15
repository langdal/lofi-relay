import { DurableObject } from "cloudflare:workers";
import { readChunks, writeChunks } from "./chunks";
import type { Env } from "./env";

/** One share: its sealed payload, its photos, and the alarm that ends it. */
export class Share extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS payload_chunks (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq));
      CREATE TABLE IF NOT EXISTS blob_chunks (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq));
    `);
  }

  /** `id` is remembered so the alarm can tell the registry which row to drop. */
  async init(space: string, ttlMs: number, id: string): Promise<void> {
    this.ctx.storage.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('space', ?), ('id', ?)", space, id);
    await this.ctx.storage.setAlarm(Date.now() + ttlMs);
  }

  putPayload(bytes: Uint8Array): void {
    writeChunks(this.ctx.storage.sql, "payload_chunks", "payload", bytes);
  }

  getPayload(): Uint8Array | null {
    return readChunks(this.ctx.storage.sql, "payload_chunks", "payload");
  }

  putBlob(hash: string, bytes: Uint8Array): void {
    writeChunks(this.ctx.storage.sql, "blob_chunks", hash, bytes);
  }

  getBlob(hash: string): Uint8Array | null {
    return readChunks(this.ctx.storage.sql, "blob_chunks", hash);
  }

  async wipe(): Promise<void> {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  async alarm(): Promise<void> {
    const row = this.ctx.storage.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = 'id'").toArray()[0];
    // Registry first: dropShare is idempotent, so a failure retries the alarm instead of counting dead bytes forever.
    // 2: this alarm and the call below are billed requests no Worker request counts.
    if (row) await this.env.REGISTRY.get(this.env.REGISTRY.idFromName("global")).dropShare(row.v, 2);
    await this.wipe();
  }
}
