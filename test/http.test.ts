import { describe, expect, it } from "vitest";
import { clientIp } from "../src/http";

const from = (addr: string | null) => clientIp(new Request("https://relay.test/", { headers: addr === null ? {} : { "CF-Connecting-IP": addr } }));

describe("clientIp: the rate-limit key", () => {
  it("keys IPv6 by its /64: one host's addresses share a bucket, another prefix does not", () => {
    expect(from("2001:db8::1")).toBe(from("2001:db8::2"));
    expect(from("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(from("2001:0DB8:0000:0000:ffff:1:2:3")).toBe("2001:db8:0:0::/64");
    expect(from("2001:db8:0:0:1::")).toBe("2001:db8:0:0::/64");
    expect(from("2001:db9::1")).not.toBe(from("2001:db8::1"));
    expect(from("::1")).toBe("0:0:0:0::/64");
  });

  it("leaves IPv4, IPv4-mapped IPv6, a missing header and garbage as they are", () => {
    expect(from("1.2.3.4")).toBe("1.2.3.4");
    expect(from("::ffff:1.2.3.4")).toBe("::ffff:1.2.3.4");
    expect(from(null)).toBe("unknown");
    for (const g of ["not an ip", "1:2:3", "1::2::3", "g::1", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0", ":"]) expect(from(g)).toBe(g);
  });
});
