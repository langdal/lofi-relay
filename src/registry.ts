import { DurableObject } from "cloudflare:workers";
import { base64urlToBytes, randomShareId, randomShortId, randomToken, sha256Base64url, sha256Hex } from "./crypto";
import type { Env } from "./env";
import { TokenBuckets } from "./rateLimit";
import { dayOf, FLUSH_INTERVAL_MS, UsageCounter, type UsageKind } from "./usage";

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

export type AdminHousehold = {
  id: string;
  app: string;
  createdAt: string;
  lastActivityAt: string | null;
  devices: { id: string; shortId: string; label: string; createdAt: string }[];
  sharesBytes: number;
  recoveryVerifier: boolean;
  teardownPending: boolean;
};

export type DeviceInfo = { id: string; shortId: string; label: string };

/** One Registry call for a hot path: rate limit, token, household, bookkeeping and the route's reads. */
export type AccessRequest = {
  token: string | null;
  ip: string;
  /** A dedicated bucket (60 s window) checked before the token: exhaustion is "limited" (429). */
  limit?: { key: string; max: number };
  /** The authenticate bucket's tag (exhaustion is "unauthorized", 401), or null for none. */
  bucket: string | null;
  /** Refuse with "no-household" (409) when the space has no household row. */
  household?: boolean;
  /** Record activity (last_activity_at, at most once per 10 minutes). */
  touch?: boolean;
  /** The app the bell subprotocol named; set while the household is still "unknown". */
  app?: string;
  /** Include the `/me` body; a device gone since authenticating is "unauthorized". */
  me?: boolean;
  /** Include the household's share bytes (for the blob and record quota). */
  shareBytes?: boolean;
  /** Durable Object calls the request makes on success, this one included (see calls.ts). */
  calls: number;
};
export type AccessResult =
  | { kind: "ok"; deviceId: string; space: string; shortId: string; me?: MeView; shareBytes?: number }
  | { kind: "unauthorized" }
  | { kind: "limited"; retryAfterMs: number }
  | { kind: "no-household" };
export type MeView = { shortId: string; teardown?: TeardownView };
export type TeardownView = {
  proposedAt: string;
  proposedByShortId: string;
  proposedByLabel: string;
  youAccepted: boolean;
  devices: { shortId: string; label: string; accepted: boolean }[];
};
export type Limit = { ok: true } | { ok: false; retryAfterMs: number };
/** "unauthorized" → 401, "not-encrypted" → 409. */
export type JoinResult = { token: string } | "unauthorized" | "not-encrypted";

const INVITE_TTL_MS = 24 * 3600_000;
const LIMIT_WINDOW_MS = 60_000;
const TOUCH_INTERVAL_MS = 10 * 60_000;
/** Open shares per household; each is a Durable Object a teardown must visit. */
const MAX_SHARES = 100;
const APP_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
/** Household ids are client-chosen (the apps use crypto.randomUUID()); anything else is refused as an unknown code. */
const CELLAR_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export class Registry extends DurableObject<Env> {
  private buckets = new TokenBuckets();
  private lastTouch = new Map<string, number>();
  /** Clock seam: tests freeze it so rate-limit bursts do not depend on how fast the runner is. */
  now: () => number = () => Date.now();
  private usage = new UsageCounter();
  private flushScheduled = false;
  /**
   * Pending WebAuthn challenges, in memory: issuing one (login/options is unauthenticated) writes no row.
   * The Registry is a single instance, so every Worker sees the same map. An eviction forgets them,
   * and a sign-in or registration that straddles it fails once and must be retried.
   */
  private challenges = new Map<string, { kind: string; expiresAt: number }>();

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
    sql.exec(`CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY, public_key BLOB NOT NULL, counter INTEGER NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS usage (
      day TEXT PRIMARY KEY, requests INTEGER NOT NULL DEFAULT 0, rows_written INTEGER NOT NULL DEFAULT 0)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS teardown_accepts (
      space TEXT NOT NULL, device_id TEXT NOT NULL, PRIMARY KEY (space, device_id))`);
  }

  /** Counts into memory; an alarm writes the batch, so no row is spent per request. */
  count(kind: UsageKind, n = 1): void {
    this.usage.count(kind, n);
    if (this.flushScheduled) return;
    this.flushScheduled = true;
    // Not awaited (count is synchronous); a failure must not leave every later count waiting for an alarm that never comes.
    this.ctx.storage.setAlarm(Date.now() + FLUSH_INTERVAL_MS).catch(() => {
      this.flushScheduled = false;
    });
  }

  async alarm(): Promise<void> {
    this.flushScheduled = false;
    // The alarm is itself a billed request. Counted straight into this flush: scheduling another
    // alarm for it would keep one firing every five minutes forever.
    this.usage.count("requests", 1);
    // Counts are drained before the SQL runs, so a failed flush loses them. Accepted: this is an estimate.
    const sql = this.ctx.storage.sql;
    for (const [day, t] of this.usage.drain()) {
      sql.exec(
        `INSERT INTO usage (day, requests, rows_written) VALUES (?1, ?2, ?3)
         ON CONFLICT(day) DO UPDATE SET requests = requests + ?2, rows_written = rows_written + ?3`,
        day,
        t.requests,
        t.rows,
      );
    }
    sql.exec("DELETE FROM usage WHERE day < ?", dayOf(Date.now() - 35 * 24 * 3600_000));
  }

  /** Today's counts: flushed rows plus what is still in memory. An estimate, by design. */
  usageToday(): { day: string; requests: number; rowsWritten: number } {
    const day = dayOf(Date.now());
    const row = this.ctx.storage.sql
      .exec<{ requests: number; rows_written: number }>("SELECT requests, rows_written FROM usage WHERE day = ?", day)
      .toArray()[0];
    const mem = this.usage.peek(day);
    return { day, requests: (row?.requests ?? 0) + mem.requests, rowsWritten: (row?.rows_written ?? 0) + mem.rows };
  }

  /** True while the session (sha256 hex of the cookie value) exists and has not expired. */
  sessionValid(tokenHash: string): boolean {
    return (
      this.ctx.storage.sql.exec("SELECT 1 FROM sessions WHERE token_hash = ? AND expires_at > ?", tokenHash, Date.now()).toArray().length > 0
    );
  }

  /** Holds a single-use WebAuthn challenge of `kind` ("register" | "login") in memory. Expired ones are swept on the way. */
  putChallenge(challenge: string, kind: string, ttlMs: number): void {
    const now = this.now();
    for (const [c, v] of this.challenges) if (v.expiresAt <= now) this.challenges.delete(c);
    this.challenges.set(challenge, { kind, expiresAt: now + ttlMs });
  }

  /** True once per challenge: it is forgotten whether or not the caller's verification then succeeds. */
  consumeChallenge(challenge: string, kind: string): boolean {
    const c = this.challenges.get(challenge);
    if (!c) return false;
    this.challenges.delete(challenge);
    return c.kind === kind && c.expiresAt > this.now();
  }

  addPasskey(id: string, publicKey: ArrayBuffer, counter: number, name: string): void {
    this.count("rows", 1);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO passkeys (id, public_key, counter, name, created_at) VALUES (?, ?, ?, ?, ?)",
      id,
      publicKey,
      counter,
      name,
      Date.now(),
    );
  }

  listPasskeys(): { id: string; name: string; createdAt: number }[] {
    return this.ctx.storage.sql
      .exec<{ id: string; name: string; created_at: number }>("SELECT id, name, created_at FROM passkeys ORDER BY created_at")
      .toArray()
      .map((r) => ({ id: r.id, name: r.name, createdAt: r.created_at }));
  }

  passkey(id: string): { id: string; publicKey: ArrayBuffer; counter: number } | null {
    const r = this.ctx.storage.sql
      .exec<{ id: string; public_key: ArrayBuffer; counter: number }>("SELECT id, public_key, counter FROM passkeys WHERE id = ?", id)
      .toArray()[0];
    return r ? { id: r.id, publicKey: r.public_key, counter: r.counter } : null;
  }

  setPasskeyCounter(id: string, counter: number): void {
    this.count("rows", 1);
    this.ctx.storage.sql.exec("UPDATE passkeys SET counter = ? WHERE id = ?", counter, id);
  }

  /** True if the passkey existed. */
  deletePasskey(id: string): boolean {
    this.count("rows", 1);
    return this.ctx.storage.sql.exec("DELETE FROM passkeys WHERE id = ?", id).rowsWritten > 0;
  }

  createSession(tokenHash: string, ttlMs: number): void {
    this.count("rows", 2);
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM sessions WHERE expires_at <= ?", Date.now());
    sql.exec("INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)", tokenHash, Date.now() + ttlMs);
  }

  deleteSession(tokenHash: string): void {
    this.count("rows", 1);
    this.ctx.storage.sql.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
  }

  /** Everything the admin list shows; no household contents. */
  adminHouseholds(): AdminHousehold[] {
    const sql = this.ctx.storage.sql;
    const devices = sql
      .exec<{ id: string; space: string; short_id: string; label: string; created_at: number }>(
        "SELECT id, space, short_id, label, created_at FROM devices ORDER BY created_at, rowid",
      )
      .toArray();
    const shares = new Map(
      sql.exec<{ space: string; n: number }>("SELECT space, SUM(bytes) AS n FROM shares GROUP BY space").toArray().map((r) => [r.space, r.n]),
    );
    const torn = new Set(sql.exec<{ space: string }>("SELECT space FROM teardowns").toArray().map((r) => r.space));
    return sql
      .exec<{ id: string; app: string; created_at: string; last_activity_at: string | null; recovery_verifier: string | null }>(
        "SELECT id, app, created_at, last_activity_at, recovery_verifier FROM households ORDER BY created_at, rowid",
      )
      .toArray()
      .map((h) => ({
        id: h.id,
        app: h.app,
        createdAt: h.created_at,
        lastActivityAt: h.last_activity_at,
        devices: devices
          .filter((d) => d.space === h.id)
          .map((d) => ({ id: d.id, shortId: d.short_id, label: d.label, createdAt: new Date(d.created_at).toISOString() })),
        sharesBytes: shares.get(h.id) ?? 0,
        recoveryVerifier: h.recovery_verifier !== null,
        teardownPending: torn.has(h.id),
      }));
  }

  /** Counts the request's Durable Object calls: all of `calls` on success, only this one on a refusal. */
  private countCalls(ok: boolean, calls: number): void {
    this.count("requests", ok ? calls : 1);
  }

  /** Calls a request made beyond what it prepaid, plus the call carrying them (see calls.ts). */
  addRequests(n: number): void {
    this.count("requests", n);
  }

  private async findDevice(token: string, ip: string, bucket: string | null): Promise<AuthResult> {
    if (bucket !== null && !this.buckets.take(`${ip}:${bucket}`, 60, LIMIT_WINDOW_MS, this.now()).ok) {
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

  /** `calls`: the request's Durable Object calls on success, this one included (calls.ts). */
  async authenticate(token: string, ip: string, bucket: string | null, calls: number): Promise<AuthResult> {
    const r = await this.findDevice(token, ip, bucket);
    this.countCalls(r.kind === "ok", calls);
    return r;
  }

  /** `calls` as for `authenticate`. */
  async limit(key: string, max: number, windowMs: number, calls: number): Promise<Limit> {
    const r = this.buckets.take(key, max, windowMs, this.now());
    this.countCalls(r.ok, calls);
    return r;
  }

  /**
   * The hot paths' one Registry call (records, blobs, bell, /me): in order, the dedicated bucket
   * (429), the token (401), the household row (409), then touch, app, `/me` and share bytes.
   * The same checks and order the separate calls had, so the wire answers are unchanged.
   */
  async access(a: AccessRequest): Promise<AccessResult> {
    const result = await this.accessChecks(a);
    this.countCalls(result.kind === "ok", a.calls);
    return result;
  }

  private async accessChecks(a: AccessRequest): Promise<AccessResult> {
    if (a.limit) {
      const l = this.buckets.take(`${a.ip}:${a.limit.key}`, a.limit.max, LIMIT_WINDOW_MS, this.now());
      if (!l.ok) return { kind: "limited", retryAfterMs: l.retryAfterMs };
    }
    if (a.token === null) return { kind: "unauthorized" };
    const auth = await this.findDevice(a.token, a.ip, a.bucket);
    if (auth.kind !== "ok") return { kind: "unauthorized" };
    const { space } = auth;
    if (a.household && !this.hasHousehold(space)) return { kind: "no-household" };
    if (a.app !== undefined) this.learnApp(space, a.app);
    if (a.touch) this.touch(space);
    const out: AccessResult = { ...auth };
    if (a.me) {
      const me = this.meOf(auth.deviceId, space);
      if (!me) return { kind: "unauthorized" };
      out.me = me;
    }
    if (a.shareBytes) out.shareBytes = this.shareBytes(space);
    return out;
  }

  private hasHousehold(space: string): boolean {
    return this.ctx.storage.sql.exec("SELECT 1 FROM households WHERE id = ?", space).toArray().length > 0;
  }

  async bootstrap(code: string, cellar: string, encrypted: boolean, app?: string): Promise<JoinResult> {
    return this.redeemHouseholdCode(code, cellar, encrypted, app);
  }

  async mintHouseholdCode(ttlMs: number): Promise<{ code: string; expiresAt: number }> {
    this.count("rows", 1);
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
    if (!valid || !CELLAR_PATTERN.test(cellar)) return "unauthorized";
    if (sql.exec("SELECT 1 FROM households WHERE id = ?", cellar).toArray().length > 0) return "unauthorized";
    if (sql.exec("SELECT 1 FROM devices WHERE space = ? LIMIT 1", cellar).toArray().length > 0) return "unauthorized";
    if (encrypted !== true) return "not-encrypted";
    this.count("rows", 2);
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

  /** Null while a teardown is pending for the space (PROTOCOL §6.4: 409). */
  async mintInvite(space: string): Promise<string | null> {
    this.count("rows", 1);
    if (this.hasTeardown(space)) return null;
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

  /** "teardown": the invite's space is being torn down; the code is left unburned (PROTOCOL §6.5). */
  async redeemInvite(code: string): Promise<{ token: string; cellar: string } | "teardown" | null> {
    const hash = await sha256Hex(code);
    const token = randomToken();
    const tokenHash = await sha256Hex(token);
    const sql = this.ctx.storage.sql;
    this.prune();
    const row = sql.exec<{ space: string }>("SELECT space FROM invites WHERE code_hash = ?", hash).toArray()[0];
    if (!row) return null;
    if (this.hasTeardown(row.space)) return "teardown";
    this.count("rows");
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

  /**
   * True if a device of `space` with this id existed and was deleted. With `by` (a device revoking
   * through POST /revoke), revoking another device while a teardown is pending is "teardown" (409):
   * the ballot must not be forced by removing the devices that have not accepted.
   */
  async revoke(space: string, id: string, by?: string): Promise<boolean | "teardown"> {
    if (by !== undefined && id !== by && this.hasTeardown(space)) return "teardown";
    this.count("rows", 1);
    return this.ctx.storage.sql.exec("DELETE FROM devices WHERE id = ? AND space = ?", id, space).rowsWritten > 0;
  }

  /** True if the token named a device, which is now deleted. */
  async leave(token: string): Promise<boolean> {
    this.count("rows", 1);
    return this.ctx.storage.sql.exec("DELETE FROM devices WHERE token_hash = ?", await sha256Hex(token)).rowsWritten > 0;
  }

  private meOf(deviceId: string, space: string): MeView | null {
    const row = this.ctx.storage.sql
      .exec<{ short_id: string }>("SELECT short_id FROM devices WHERE id = ? AND space = ?", deviceId, space)
      .toArray()[0];
    if (!row) return null;
    const teardown = this.teardownFor(deviceId, space);
    return teardown ? { shortId: row.short_id, teardown } : { shortId: row.short_id };
  }

  private hasTeardown(space: string): boolean {
    return this.ctx.storage.sql.exec("SELECT 1 FROM teardowns WHERE space = ?", space).toArray().length > 0;
  }

  /** PROTOCOL §7. False (409) if a proposal exists or the caller is not a device of the space. */
  proposeTeardown(deviceId: string, space: string): boolean {
    this.count("rows", 3);
    const sql = this.ctx.storage.sql;
    if (this.hasTeardown(space)) return false;
    const me = sql
      .exec<{ short_id: string; label: string }>("SELECT short_id, label FROM devices WHERE id = ? AND space = ?", deviceId, space)
      .toArray()[0];
    if (!me) return false;
    sql.exec(
      "INSERT INTO teardowns (space, proposed_at, proposed_by_short_id, proposed_by_label) VALUES (?, ?, ?, ?)",
      space,
      new Date().toISOString(),
      me.short_id,
      me.label,
    );
    sql.exec("INSERT INTO teardown_accepts (space, device_id) VALUES (?, ?)", space, deviceId);
    sql.exec("DELETE FROM invites WHERE space = ?", space);
    return true;
  }

  /** True if a proposal was removed. */
  withdrawTeardown(space: string): boolean {
    this.count("rows", 1);
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM teardown_accepts WHERE space = ?", space);
    return sql.exec("DELETE FROM teardowns WHERE space = ?", space).rowsWritten > 0;
  }

  /** False (404) with no proposal; otherwise adds the caller idempotently. */
  acceptTeardown(deviceId: string, space: string): boolean {
    this.count("rows", 1);
    if (!this.hasTeardown(space)) return false;
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO teardown_accepts (space, device_id) VALUES (?, ?)", space, deviceId);
    return true;
  }

  /** A proposal exists and every current device has accepted (stale accepted ids are harmless). */
  isRipe(space: string): boolean {
    if (!this.hasTeardown(space)) return false;
    return (
      this.ctx.storage.sql
        .exec(
          `SELECT 1 FROM devices d WHERE d.space = ?1
           AND NOT EXISTS (SELECT 1 FROM teardown_accepts a WHERE a.space = ?1 AND a.device_id = d.id) LIMIT 1`,
          space,
        )
        .toArray().length === 0
    );
  }

  /** The `/me` ballot shape (PROTOCOL §6.9), or null with no proposal. */
  teardownFor(deviceId: string, space: string): TeardownView | null {
    const sql = this.ctx.storage.sql;
    const t = sql
      .exec<{ proposed_at: string; proposed_by_short_id: string; proposed_by_label: string }>(
        "SELECT proposed_at, proposed_by_short_id, proposed_by_label FROM teardowns WHERE space = ?",
        space,
      )
      .toArray()[0];
    if (!t) return null;
    const accepted = new Set(
      sql.exec<{ device_id: string }>("SELECT device_id FROM teardown_accepts WHERE space = ?", space).toArray().map((r) => r.device_id),
    );
    const devices = sql
      .exec<{ id: string; short_id: string; label: string }>(
        "SELECT id, short_id, label FROM devices WHERE space = ? ORDER BY created_at, rowid",
        space,
      )
      .toArray();
    return {
      proposedAt: t.proposed_at,
      proposedByShortId: t.proposed_by_short_id,
      proposedByLabel: t.proposed_by_label,
      youAccepted: accepted.has(deviceId),
      devices: devices.map((d) => ({ shortId: d.short_id, label: d.label, accepted: accepted.has(d.id) })),
    };
  }

  /** The last step of a teardown: credentials, ballot, share rows and the household row. Idempotent. */
  deleteHousehold(space: string): void {
    this.count("rows", 3);
    const sql = this.ctx.storage.sql;
    this.ctx.storage.transactionSync(() => {
      for (const table of ["devices", "invites", "teardowns", "teardown_accepts", "shares"]) {
        sql.exec(`DELETE FROM ${table} WHERE space = ?`, space);
      }
      sql.exec("DELETE FROM households WHERE id = ?", space);
    });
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

  /** 201 stored, 204 already that verifier, 200 replaced (`current` hashes to the stored one), 409 otherwise. */
  async setVerifier(space: string, verifier: string, current?: string): Promise<201 | 204 | 200 | 409> {
    const sql = this.ctx.storage.sql;
    const row = sql.exec<{ recovery_verifier: string | null }>("SELECT recovery_verifier FROM households WHERE id = ?", space).toArray()[0];
    if (!row) return 409;
    const stored = row.recovery_verifier;
    if (stored === verifier) return 204;
    let status: 201 | 200 = 201;
    if (stored !== null) {
      const bytes = current === undefined ? null : base64urlToBytes(current);
      if (!bytes || (await sha256Base64url(bytes)) !== stored) return 409;
      status = 200;
    }
    this.count("rows");
    try {
      sql.exec("UPDATE households SET recovery_verifier = ? WHERE id = ?", verifier, space);
    } catch {
      return 409; // UNIQUE: another household holds this verifier
    }
    return status;
  }

  /** Admin (Task 9): forgets the household's verifier. */
  clearVerifier(space: string): void {
    this.count("rows", 1);
    this.ctx.storage.sql.exec("UPDATE households SET recovery_verifier = NULL WHERE id = ?", space);
  }

  /** A device for the household whose verifier is `keyHashB64`; "teardown" leaves the credentials untouched. */
  async claim(keyHashB64: string): Promise<{ token: string; cellar: string } | "no-match" | "teardown"> {
    const sql = this.ctx.storage.sql;
    const row = sql.exec<{ id: string }>("SELECT id FROM households WHERE recovery_verifier = ?", keyHashB64).toArray()[0];
    if (!row) return "no-match";
    if (this.hasTeardown(row.id)) return "teardown";
    const token = randomToken();
    this.addDevice(row.id, await sha256Hex(token), "recovered device");
    return { token, cellar: row.id };
  }

  /** Sets `app` only while it is still "unknown" (a bootstrap that named none). */
  private learnApp(space: string, app: string): void {
    if (!APP_PATTERN.test(app)) return;
    this.ctx.storage.sql.exec("UPDATE households SET app = ? WHERE id = ? AND app = 'unknown'", app, space);
  }

  /** Sets last_activity_at; at most one write per space per 10 minutes. */
  touch(space: string): void {
    const now = Date.now();
    const last = this.lastTouch.get(space);
    if (last !== undefined && now - last < TOUCH_INTERVAL_MS) return;
    this.lastTouch.set(space, now);
    this.count("rows");
    this.ctx.storage.sql.exec(
      "UPDATE households SET last_activity_at = ? WHERE id = ?",
      new Date(now).toISOString(),
      space,
    );
  }

  /** PROTOCOL §5: 24 CSPRNG bytes, base64url, so 32 characters. Null (409) when the household already has MAX_SHARES open. */
  createShare(space: string): string | null {
    const open = this.ctx.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM shares WHERE space = ?", space).one().n;
    if (open >= MAX_SHARES) return null;
    this.count("rows", 1);
    const id = randomShareId();
    this.ctx.storage.sql.exec("INSERT INTO shares (id, space, bytes, created_at) VALUES (?, ?, 0, ?)", id, space, Date.now());
    return id;
  }

  shareOwner(id: string): string | null {
    const r = this.ctx.storage.sql.exec<{ space: string }>("SELECT space FROM shares WHERE id = ?", id).toArray()[0];
    return r ? r.space : null;
  }

  /**
   * Quota for a share write, checked and recorded in one step (no await between them), so parallel
   * share PUTs cannot all pass a check made before any of them is counted. `householdBytes` is the
   * household's stored record and blob bytes, read by the caller just before. Release with
   * `releaseShareBytes` if the write then fails.
   */
  reserveShareBytes(space: string, id: string, delta: number, max: number, householdBytes: number): { ok: true } | { ok: false; used: number } | { ok: false; gone: true } {
    // The share may have been acked or torn down since the caller's owner check (404).
    if (this.shareOwner(id) !== space) return { ok: false, gone: true };
    const used = this.shareBytes(space) + householdBytes;
    if (used + delta > max) return { ok: false, used };
    this.count("rows", 1);
    this.ctx.storage.sql.exec("UPDATE shares SET bytes = bytes + ? WHERE id = ?", delta, id);
    return { ok: true };
  }

  /** Gives back a reservation whose write did not happen. */
  releaseShareBytes(id: string, n: number): void {
    this.count("rows", 1);
    this.ctx.storage.sql.exec("UPDATE shares SET bytes = MAX(0, bytes - ?) WHERE id = ?", n, id);
  }

  /**
   * Deleting the row is what gives the share's bytes back to the quota. `requests`: calls the
   * caller counts here because no Worker request carries them (the share's expiry alarm).
   */
  dropShare(id: string, requests = 0): void {
    this.count("rows", 1);
    if (requests > 0) this.count("requests", requests);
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
    this.count("rows", 2);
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
