/** The relay's own request and row-write counts: kept in memory, flushed in batches (never a row per request). */
export const FLUSH_INTERVAL_MS = 5 * 60_000;
export const USAGE_LIMITS = { requests: 100_000, rowsWritten: 100_000, storageBytes: 5_368_709_120 };

export type UsageKind = "requests" | "rows";
export type Tally = { requests: number; rows: number };

export const dayOf = (ms: number): string => new Date(ms).toISOString().slice(0, 10);

export class UsageCounter {
  private pending = new Map<string, Tally>();

  count(kind: UsageKind, n: number, now = Date.now()): void {
    const day = dayOf(now);
    const t = this.pending.get(day) ?? { requests: 0, rows: 0 };
    t[kind] += n;
    this.pending.set(day, t);
  }

  /** What has been counted for `day` and not yet flushed. */
  peek(day: string): Tally {
    return this.pending.get(day) ?? { requests: 0, rows: 0 };
  }

  /** Hands over everything pending and starts again from zero. */
  drain(): [string, Tally][] {
    const out = [...this.pending];
    this.pending = new Map();
    return out;
  }
}
