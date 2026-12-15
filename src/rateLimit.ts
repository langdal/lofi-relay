export type BucketResult = { ok: true } | { ok: false; retryAfterMs: number };

/** Token bucket per key (PROTOCOL §0.5): starts full, refills continuously at max/windowMs, each take costs 1. */
export class TokenBuckets {
  private buckets = new Map<string, { tokens: number; at: number }>();

  take(key: string, max: number, windowMs: number, now: number): BucketResult {
    const b = this.buckets.get(key) ?? { tokens: max, at: now };
    b.tokens = Math.min(max, b.tokens + ((now - b.at) / windowMs) * max);
    b.at = now;
    this.buckets.set(key, b);
    if (b.tokens >= 1) {
      b.tokens -= 1;
      this.prune(now, windowMs);
      return { ok: true };
    }
    return { ok: false, retryAfterMs: Math.ceil(((1 - b.tokens) / max) * windowMs) };
  }

  /** Drop buckets that have refilled completely (they are indistinguishable from fresh ones). */
  private prune(now: number, windowMs: number): void {
    if (this.buckets.size < 1000) return;
    for (const [k, b] of this.buckets) if (now - b.at >= windowMs) this.buckets.delete(k);
  }
}
