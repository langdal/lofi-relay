import { DurableObject } from "cloudflare:workers";
import { readChunks, writeChunks } from "./chunks";
import type { Env } from "./env";

export class Household extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.initSchema();
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  private initSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, version INTEGER NOT NULL, size INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS record_chunks (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq));
      CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, size INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS blob_chunks (key TEXT, seq INTEGER, data BLOB, PRIMARY KEY(key, seq));
    `);
  }

  /** The bell (PROTOCOL §3). Sockets live in the hibernation API, never in memory. */
  override fetch(_req: Request): Response {
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  /** Sent to every open socket, the writer's included. */
  ring(id: string, version: number): void {
    const msg = JSON.stringify({ id, version });
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(msg);
      } catch {
        // a socket that died between listing and sending
      }
    }
  }

  closeAll(code = 1000): void {
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(code);
      } catch {
        // already closing
      }
    }
  }

  /** Teardown (PROTOCOL §7): hang up every bell socket, then erase everything. Idempotent. */
  async wipe(): Promise<void> {
    this.closeAll();
    await this.ctx.storage.deleteAll();
    // deleteAll drops the tables; leave the resident instance empty but usable (a re-bootstrap of the same id, or a racing request).
    this.initSchema();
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

  hasBlob(hash: string): boolean {
    return this.ctx.storage.sql.exec("SELECT 1 FROM blobs WHERE hash = ?", hash).toArray().length > 0;
  }

  getBlob(hash: string): Uint8Array | null {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() =>
      sql.exec("SELECT 1 FROM blobs WHERE hash = ?", hash).toArray().length > 0
        ? (readChunks(sql, "blob_chunks", hash) ?? new Uint8Array(0))
        : null,
    );
  }

  /** Write-once: an existing hash is never overwritten (PROTOCOL §4). */
  putBlob(hash: string, bytes: Uint8Array): "stored" | "exists" {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      if (sql.exec("SELECT 1 FROM blobs WHERE hash = ?", hash).toArray().length > 0) return "exists";
      writeChunks(sql, "blob_chunks", hash, bytes);
      sql.exec("INSERT INTO blobs (hash, size) VALUES (?, ?)", hash, bytes.byteLength);
      return "stored";
    });
  }

  blobBytes(): number {
    return (this.ctx.storage.sql.exec("SELECT COALESCE(SUM(size), 0) AS n FROM blobs").one() as { n: number }).n;
  }

  /** A client message is never expected; accepting it keeps a hibernated socket from throwing. */
  webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): void {}

  webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // already closed, or a code that may not be echoed
    }
  }
}
