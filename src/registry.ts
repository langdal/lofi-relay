import { DurableObject } from "cloudflare:workers";
import { randomShareId, randomShortId, randomToken, sha256Hex } from "./crypto";
import type { Env } from "./env";
import { TokenBuckets } from "./rateLimit";

export type AuthResult =
  | { kind: "ok"; deviceId: string; space: string; shortId: string }
  | { kind: "unauthorized" }
  | { kind: "limited"; retryAfterMs: number };

export type HouseholdRow = {
  id: string;
  app: string;
  createdAt: string;
  lastActivityAt: string | null;
  hasRecoveryVerifier: boolean;
};

export type DeviceInfo = { id: string; shortId: string; label: string };
export type Limit = { ok: true } | { ok: false; retryAfterMs: number };
/** "unauthorized" → 401, "not-encrypted" → 409. */
export type JoinResult = { token: string } | "unauthorized" | "not-encrypted";

const INVITE_TTL_MS = 24 * 3600_000;
const TOUCH_INTERVAL_MS = 10 * 60_000;
const APP_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;

export class Registry extends DurableObject<Env> {
  private buckets = new TokenBuckets();
  private lastTouch = new Map<string, number>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sql = ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, space TEXT NOT NULL,
      label TEXT NOT NULL, short_id TEXT NOT NULL, created_at INTEGER NOT NULL)`);
    sql.exec(`CREATE INDEX IF NOT EXISTS devices_space ON devices (space)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS invites (
      code_hash TEXT PRIMARY KEY, space TEXT NOT NULL, expires_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS household_codes (
      code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS households (
      id TEXT PRIMARY KEY, app TEXT NOT NULL, encrypted INTEGER NOT NULL,
      created_at TEXT NOT NULL, last_activity_at TEXT, recovery_verifier TEXT UNIQUE)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY, space TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`);
    sql.exec(`CREATE INDEX IF NOT EXISTS shares_space ON shares (space)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS teardowns (
      space TEXT PRIMARY KEY, proposed_at TEXT NOT NULL,
      proposed_by_short_id TEXT NOT NULL, proposed_by_label TEXT NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS teardown_accepts (
      space TEXT NOT NULL, device_id TEXT NOT NULL, PRIMARY KEY (space, device_id))`);
  }

  async authenticate(token: string, ip: string, bucket: string | null): Promise<AuthResult> {
    if (bucket !== null && !this.buckets.take(`${ip}:${bucket}`, 60, 60_000, Date.now()).ok) {
      return { kind: "unauthorized" };
    }
    const hash = await sha256Hex(token);
    const row = this.ctx.storage.sql
      .exec<{ id: string; space: string; short_id: string }>(
        "SELECT id, space, short_id FROM devices WHERE token_hash = ?",
        hash,
      )
      .toArray()[0];
    if (!row) return { kind: "unauthorized" };
    return { kind: "ok", deviceId: row.id, space: row.space, shortId: row.short_id };
  }

  async limit(key: string, max: number, windowMs: number): Promise<Limit> {
    return this.buckets.take(key, max, windowMs, Date.now());
  }

  async bootstrap(code: string, cellar: string, encrypted: boolean, app?: string): Promise<JoinResult> {
    return this.redeemHouseholdCode(code, cellar, encrypted, app);
  }

  async mintHouseholdCode(ttlMs: number): Promise<{ code: string; expiresAt: number }> {
    this.prune();
    const code = randomToken();
    const expiresAt = Date.now() + ttlMs;
    this.ctx.storage.sql.exec(
      "INSERT INTO household_codes (code_hash, expires_at) VALUES (?, ?)",
      await sha256Hex(code),
      expiresAt,
    );
    return { code, expiresAt };
  }

  async redeemHouseholdCode(code: string, cellar: string, encrypted: boolean, app?: string): Promise<JoinResult> {
    const hash = await sha256Hex(code);
    const token = randomToken();
    const tokenHash = await sha256Hex(token);
    const sql = this.ctx.storage.sql;
    this.prune();
    const valid = sql.exec("SELECT 1 FROM household_codes WHERE code_hash = ?", hash).toArray().length > 0;
    if (!valid || cellar === "") return "unauthorized";
    if (sql.exec("SELECT 1 FROM households WHERE id = ?", cellar).toArray().length > 0) return "unauthorized";
    if (sql.exec("SELECT 1 FROM devices WHERE space = ? LIMIT 1", cellar).toArray().length > 0) return "unauthorized";
    if (encrypted !== true) return "not-encrypted";
    sql.exec("DELETE FROM household_codes WHERE code_hash = ?", hash);
    sql.exec(
      "INSERT INTO households (id, app, encrypted, created_at) VALUES (?, ?, 1, ?)",
      cellar,
      typeof app === "string" && APP_PATTERN.test(app) ? app : "unknown",
      new Date().toISOString(),
    );
    this.addDevice(cellar, tokenHash, "bootstrap device");
    return { token };
  }

  async mintInvite(space: string): Promise<string> {
    this.prune();
    const code = randomToken();
    this.ctx.storage.sql.exec(
      "INSERT INTO invites (code_hash, space, expires_at) VALUES (?, ?, ?)",
      await sha256Hex(code),
      space,
      Date.now() + INVITE_TTL_MS,
    );
    return code;
  }

  async redeemInvite(code: string): Promise<{ token: string; cellar: string } | null> {
    const hash = await sha256Hex(code);
    const token = randomToken();
    const tokenHash = await sha256Hex(token);
    const sql = this.ctx.storage.sql;
    this.prune();
    const row = sql.exec<{ space: string }>("SELECT space FROM invites WHERE code_hash = ?", hash).toArray()[0];
    if (!row) return null;
    sql.exec("DELETE FROM invites WHERE code_hash = ?", hash);
    this.addDevice(row.space, tokenHash, "invited device");
    return { token, cellar: row.space };
  }

  async devices(space: string): Promise<DeviceInfo[]> {
    return this.ctx.storage.sql
      .exec<{ id: string; short_id: string; label: string }>(
        "SELECT id, short_id, label FROM devices WHERE space = ? ORDER BY created_at, rowid",
        space,
      )
      .toArray()
      .map((r) => ({ id: r.id, shortId: r.short_id, label: r.label }));
  }

  /** True if a device of `space` with this id existed and was deleted. */
  async revoke(space: string, id: string): Promise<boolean> {
    return this.ctx.storage.sql.exec("DELETE FROM devices WHERE id = ? AND space = ?", id, space).rowsWritten > 0;
  }

  /** True if the token named a device, which is now deleted. */
  async leave(token: string): Promise<boolean> {
    return this.ctx.storage.sql.exec("DELETE FROM devices WHERE token_hash = ?", await sha256Hex(token)).rowsWritten > 0;
  }

  async me(deviceId: string, space: string): Promise<{ shortId: string } | null> {
    const row = this.ctx.storage.sql
      .exec<{ short_id: string }>("SELECT short_id FROM devices WHERE id = ? AND space = ?", deviceId, space)
      .toArray()[0];
    return row ? { shortId: row.short_id } : null;
  }

  async household(space: string): Promise<HouseholdRow | null> {
    const r = this.ctx.storage.sql
      .exec<{
        id: string;
        app: string;
        created_at: string;
        last_activity_at: string | null;
        recovery_verifier: string | null;
      }>("SELECT id, app, created_at, last_activity_at, recovery_verifier FROM households WHERE id = ?", space)
      .toArray()[0];
    if (!r) return null;
    return {
      id: r.id,
      app: r.app,
      createdAt: r.created_at,
      lastActivityAt: r.last_activity_at,
      hasRecoveryVerifier: r.recovery_verifier !== null,
    };
  }

  /** Sets `app` only while it is still "unknown" (a bootstrap that named none). */
  async learnApp(space: string, app: string): Promise<void> {
    if (!APP_PATTERN.test(app)) return;
    this.ctx.storage.sql.exec("UPDATE households SET app = ? WHERE id = ? AND app = 'unknown'", app, space);
  }

  /** Sets last_activity_at; at most one write per space per 10 minutes. */
  async touch(space: string): Promise<void> {
    const now = Date.now();
    const last = this.lastTouch.get(space);
    if (last !== undefined && now - last < TOUCH_INTERVAL_MS) return;
    this.lastTouch.set(space, now);
    this.ctx.storage.sql.exec(
      "UPDATE households SET last_activity_at = ? WHERE id = ?",
      new Date(now).toISOString(),
      space,
    );
  }

  /** PROTOCOL §5: 24 CSPRNG bytes, base64url, so 32 characters. */
  createShare(space: string): string {
    const id = randomShareId();
    this.ctx.storage.sql.exec("INSERT INTO shares (id, space, bytes, created_at) VALUES (?, ?, 0, ?)", id, space, Date.now());
    return id;
  }

  shareOwner(id: string): string | null {
    const r = this.ctx.storage.sql.exec<{ space: string }>("SELECT space FROM shares WHERE id = ?", id).toArray()[0];
    return r ? r.space : null;
  }

  addShareBytes(id: string, n: number): void {
    this.ctx.storage.sql.exec("UPDATE shares SET bytes = bytes + ? WHERE id = ?", n, id);
  }

  /** Deleting the row is what gives the share's bytes back to the quota. */
  dropShare(id: string): void {
    this.ctx.storage.sql.exec("DELETE FROM shares WHERE id = ?", id);
  }

  sharesOf(space: string): string[] {
    return this.ctx.storage.sql
      .exec<{ id: string }>("SELECT id FROM shares WHERE space = ?", space)
      .toArray()
      .map((r) => r.id);
  }

  shareBytes(space: string): number {
    return this.ctx.storage.sql.exec<{ n: number }>("SELECT COALESCE(SUM(bytes), 0) AS n FROM shares WHERE space = ?", space).one().n;
  }

  private addDevice(space: string, tokenHash: string, label: string): void {
    const sql = this.ctx.storage.sql;
    const taken = new Set(
      sql.exec<{ short_id: string }>("SELECT short_id FROM devices WHERE space = ?", space).toArray().map((r) => r.short_id),
    );
    sql.exec(
      "INSERT INTO devices (id, token_hash, space, label, short_id, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      crypto.randomUUID(),
      tokenHash,
      space,
      label,
      randomShortId(taken),
      Date.now(),
    );
  }

  private prune(): void {
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM invites WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM household_codes WHERE expires_at <= ?", now);
  }
}
