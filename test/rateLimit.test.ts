import { describe, expect, it } from "vitest";
import { TokenBuckets } from "../src/rateLimit";

describe("TokenBuckets", () => {
  it("allows max takes, then refuses with a ceil'd retryAfterMs", () => {
    const b = new TokenBuckets();
    for (let i = 0; i < 5; i++) expect(b.take("k", 5, 60_000, 0).ok).toBe(true);
    expect(b.take("k", 5, 60_000, 0)).toEqual({ ok: false, retryAfterMs: 12_000 });
  });

  it("refills continuously and keys are independent", () => {
    const b = new TokenBuckets();
    for (let i = 0; i < 5; i++) b.take("k", 5, 60_000, 0);
    expect(b.take("k", 5, 60_000, 11_000).ok).toBe(false);
    expect(b.take("k", 5, 60_000, 12_000).ok).toBe(true);
    expect(b.take("other", 5, 60_000, 12_000).ok).toBe(true);
  });

  it("never refills beyond max", () => {
    const b = new TokenBuckets();
    b.take("k", 2, 1000, 0);
    for (let i = 0; i < 2; i++) expect(b.take("k", 2, 1000, 1_000_000).ok).toBe(true);
    expect(b.take("k", 2, 1000, 1_000_000).ok).toBe(false);
  });
});
