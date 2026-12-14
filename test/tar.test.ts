import { describe, expect, it } from "vitest";
import { tarEnd, tarEntry, tarPadding } from "../src/tar";

const text = (b: Uint8Array, at: number, len: number) => new TextDecoder().decode(b.slice(at, at + len)).replace(/\0.*$/, "");

describe("tar", () => {
  it("writes a ustar header whose checksum is the byte sum with the field as spaces", () => {
    const h = tarEntry("records/abc", 1234);
    expect(h.length).toBe(512);
    expect(text(h, 0, 100)).toBe("records/abc");
    expect(text(h, 124, 12)).toBe("00000002322"); // 1234 octal
    expect(text(h, 257, 5)).toBe("ustar");
    expect(h[156]).toBe(0x30);
    const stored = parseInt(text(h, 148, 6), 8);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i]!;
    expect(stored).toBe(sum);
    expect(h[154]).toBe(0);
    expect(h[155]).toBe(0x20);
  });

  it("matches the checksum GNU tar computes for a known entry", () => {
    // name "a", size 0, mode 0644, mtime 0: 'a'(97) + "0000644\0"... recomputed independently below
    const h = tarEntry("a", 0);
    const fields = [..."a", ..."0000644", ..."0000000", ..."0000000", ..."00000000000", ..."00000000000", "0", ..."ustar", ..."00"];
    const expected = fields.reduce((n, c) => n + c.charCodeAt(0), 0) + 8 * 0x20;
    expect(parseInt(text(h, 148, 6), 8)).toBe(expected);
  });

  it("pads to a block and ends with two zero blocks", () => {
    expect(tarPadding(0).length).toBe(0);
    expect(tarPadding(1).length).toBe(511);
    expect(tarPadding(512).length).toBe(0);
    expect(tarPadding(513).length).toBe(511);
    expect(tarEnd().length).toBe(1024);
  });

  it("refuses a name over 100 bytes", () => {
    expect(() => tarEntry("x".repeat(101), 1)).toThrow();
  });
});
