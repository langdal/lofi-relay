import { DurableObject } from "cloudflare:workers";
import { readChunks, writeChunks } from "./chunks";
import type { Env } from "./env";

export type ExportItem =
  | { cursor: string; kind: "record"; name: string; version: number; bytes: Uint8Array }
  | { cursor: string; kind: "blob"; name: string; bytes: Uint8Array };

/** What a write must fit in: `otherBytes` stored elsewhere (the household's shares) and the household's `max`. */
export type Quota = { otherBytes: number; max: number };
export type RecordWrite = { ok: boolean; version: number } | { overQuota: number };

/** A household's devices each hold one or two sockets; more than this is not a household. */
const MAX_SOCKETS = 50;

export class Household extends DurableObject<Env> {
  private accepted = 0;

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

  /**
   * The bell (PROTOCOL §3). Sockets live in the hibernation API, never in memory. At MAX_SOCKETS open
   * sockets the oldest is closed with 1013 to make room: a refusal would make the app retry every
   * 5 s forever, and the oldest is likely a phone that left without closing.
   */
  override fetch(_req: Request): Response {
    // getWebSockets() has no documented order, so each socket carries when it was accepted.
    const accepted = (ws: WebSocket) => (ws.deserializeAttachment() as { at: number; n: number } | null) ?? { at: 0, n: 0 };
    const live = this.ctx
      .getWebSockets()
      .filter((ws) => ws.readyState === WebSocket.OPEN)
      .sort((a, b) => accepted(a).at - accepted(b).at || accepted(a).n - accepted(b).n);
    for (const ws of live.slice(0, Math.max(0, live.length - MAX_SOCKETS + 1))) {
      try {
        ws.close(1013, "too many sockets");
      } catch {
        // already closing
      }
    }
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    // `n` orders sockets accepted in the same millisecond (it restarts after hibernation, where `at` already differs).
    pair[1].serializeAttachment({ at: Date.now(), n: this.accepted++ });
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

  /**
   * PROTOCOL §2.3: `ifMatch` null means "create"; a missing record is at version 0.
   * A successful write rings the bell in the same call, so a PUT costs one Household request.
   * With `quota`, checked after the version: the household's stored bytes (blobs and records, this
   * record's old size taken out) plus `otherBytes` (its shares) plus this body must fit in `max`;
   * otherwise nothing is written and `overQuota` is the bytes in use.
   */
  putRecord(id: string, bytes: Uint8Array, ifMatch: number | null, quota?: Quota): RecordWrite {
    const r = this.writeRecord(id, bytes, ifMatch, quota);
    if ("ok" in r && r.ok) this.ring(id, r.version);
    return r;
  }

  private writeRecord(id: string, bytes: Uint8Array, ifMatch: number | null, quota?: Quota): RecordWrite {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      const row = sql.exec("SELECT version, size FROM records WHERE id = ?", id).toArray()[0] as { version: number; size: number } | undefined;
      const current = row?.version ?? 0;
      if (current !== (ifMatch ?? 0)) return { ok: false, version: current };
      if (quota) {
        const used = this.storedBytes() + quota.otherBytes;
        if (used - (row?.size ?? 0) + bytes.byteLength > quota.max) return { overQuota: used };
      }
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

  /** Everything this household stores that counts against its quota: records and blobs. */
  storedBytes(): number {
    return this.recordBytes() + this.blobBytes();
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

  /**
   * Write-once: an existing hash is never overwritten (PROTOCOL §4). With `quota`, the household's
   * stored bytes (blobs and records) plus `otherBytes` (its shares) plus this body must fit in `max`, checked in the same
   * transaction as the write; otherwise nothing is written and `overQuota` is the bytes in use.
   * Checked even for a hash already stored, as the Node relay does.
   */
  putBlob(hash: string, bytes: Uint8Array, quota?: Quota): "stored" | "exists" | { overQuota: number } {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      if (quota) {
        const used = this.storedBytes() + quota.otherBytes;
        if (used + bytes.byteLength > quota.max) return { overQuota: used };
      }
      if (sql.exec("SELECT 1 FROM blobs WHERE hash = ?", hash).toArray().length > 0) return "exists";
      writeChunks(sql, "blob_chunks", hash, bytes);
      sql.exec("INSERT INTO blobs (hash, size) VALUES (?, ?)", hash, bytes.byteLength);
      return "stored";
    });
  }

  blobBytes(): number {
    return (this.ctx.storage.sql.exec("SELECT COALESCE(SUM(size), 0) AS n FROM blobs").one() as { n: number }).n;
  }

  /**
   * Export (Task 9): the item after `cursor` (null starts), records first then blobs, each in id order.
   * One item per call so the caller's memory is bounded by the largest single value.
   */
  exportNext(cursor: string | null): ExportItem | null {
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      if (cursor === null || cursor.startsWith("r:")) {
        const row = sql
          .exec("SELECT id, version FROM records WHERE id > ? ORDER BY id LIMIT 1", cursor === null ? "" : cursor.slice(2))
          .toArray()[0] as { id: string; version: number } | undefined;
        if (row) {
          return { cursor: `r:${row.id}`, kind: "record", name: row.id, version: row.version, bytes: readChunks(sql, "record_chunks", row.id) ?? new Uint8Array(0) } as ExportItem;
        }
      }
      const after = cursor !== null && cursor.startsWith("b:") ? cursor.slice(2) : "";
      const blob = sql.exec("SELECT hash FROM blobs WHERE hash > ? ORDER BY hash LIMIT 1", after).toArray()[0] as { hash: string } | undefined;
      if (!blob) return null;
      return { cursor: `b:${blob.hash}`, kind: "blob", name: blob.hash, bytes: readChunks(sql, "blob_chunks", blob.hash) ?? new Uint8Array(0) } as ExportItem;
    });
  }

  /** The apps never send anything ("ping" is answered by the auto-response and never gets here): any message closes that socket. */
  webSocketMessage(ws: WebSocket, _message: string | ArrayBuffer): void {
    try {
      ws.close(1008, "no client messages");
    } catch {
      // already closing
    }
  }

  webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // already closed, or a code that may not be echoed
    }
  }
}
