import { describe, expect, it } from "vitest";
import {
  base64urlToBytes,
  randomShortId,
  randomToken,
  sha256Base64url,
  sha256Hex,
  timingSafeEqualHex,
} from "../src/crypto";

describe("crypto", () => {
  it("randomToken is 43 base64url chars and differs per call", () => {
    const a = randomToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken()).not.toBe(a);
  });

  it("sha256Hex matches the known vector", async () => {
    expect(await sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("sha256Base64url hashes bytes, unpadded", async () => {
    expect(await sha256Base64url(new TextEncoder().encode("abc"))).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  });

  it("base64urlToBytes round-trips and rejects junk", () => {
    expect(Array.from(base64urlToBytes("AQID")!)).toEqual([1, 2, 3]);
    expect(Array.from(base64urlToBytes("-_8")!)).toEqual([251, 255]);
    expect(base64urlToBytes("a+b/")).toBeNull();
    expect(base64urlToBytes("a=")).toBeNull();
    expect(base64urlToBytes("a")).toBeNull();
  });

  it("randomShortId draws 4 chars from the alphabet and avoids taken ids", () => {
    const alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    const taken = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const id = randomShortId(taken);
      expect(id).toHaveLength(4);
      for (const ch of id) expect(alphabet).toContain(ch);
      expect(taken.has(id)).toBe(false);
      taken.add(id);
    }
  });

  it("randomShortId throws once the 100 retries are exhausted", () => {
    const everything = { has: () => true } as unknown as Set<string>;
    expect(() => randomShortId(everything)).toThrow();
  });

  it("timingSafeEqualHex compares equal-length strings and rejects others", () => {
    expect(timingSafeEqualHex("abcd", "abcd")).toBe(true);
    expect(timingSafeEqualHex("abcd", "abce")).toBe(false);
    expect(timingSafeEqualHex("abcd", "abc")).toBe(false);
  });
});

describe("base64urlToBytes canonical form", () => {
  it("rejects a final character with stray low bits", async () => {
    const { base64urlToBytes } = await import("../src/crypto");
    expect(base64urlToBytes("AA")).toEqual(new Uint8Array([0]));
    expect(base64urlToBytes("AB")).toBeNull(); // decodes to [0] too, but is not what encoding produces
    expect(base64urlToBytes("A".repeat(42) + "B")).toBeNull();
    expect(base64urlToBytes("A".repeat(43))).toEqual(new Uint8Array(32));
  });
});
