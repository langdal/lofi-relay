import { DurableObject } from "cloudflare:workers";
import { readChunks, writeChunks } from "./chunks";
import type { Env } from "./env";

/** One share: its sealed payload, its photos, and the alarm that ends it. */
export class Share extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.initSchema();
  }

  private initSchema(): void {
    this.ctx.storage.sql.exec(`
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

  /**
   * False, writing nothing, once the share is gone (acked, expired or torn down: no `id` in meta).
   * Checked here, in the object that wipes, so a PUT that passed the registry's checks before an
   * ack cannot leave bytes in a share nothing counts or expires.
   */
  putPayload(bytes: Uint8Array): boolean {
    if (!this.live()) return false;
    writeChunks(this.ctx.storage.sql, "payload_chunks", "payload", bytes);
    return true;
  }

  private live(): boolean {
    return this.ctx.storage.sql.exec("SELECT 1 FROM meta WHERE k = 'id'").toArray().length > 0;
  }

  getPayload(): Uint8Array | null {
    return readChunks(this.ctx.storage.sql, "payload_chunks", "payload");
  }

  /** As putPayload. */
  putBlob(hash: string, bytes: Uint8Array): boolean {
    if (!this.live()) return false;
    writeChunks(this.ctx.storage.sql, "blob_chunks", hash, bytes);
    return true;
  }

  getBlob(hash: string): Uint8Array | null {
    return readChunks(this.ctx.storage.sql, "blob_chunks", hash);
  }

  async wipe(): Promise<void> {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    // deleteAll drops the tables; keep the resident instance usable (a racing write is then refused, not a 500).
    this.initSchema();
  }

  async alarm(): Promise<void> {
    const row = this.ctx.storage.sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = 'id'").toArray()[0];
    // Registry first: dropShare is idempotent, so a failure retries the alarm instead of counting dead bytes forever.
    // 2: this alarm and the call below are billed requests no Worker request counts.
    if (row) await this.env.REGISTRY.get(this.env.REGISTRY.idFromName("global")).dropShare(row.v, 2);
    await this.wipe();
  }
}
