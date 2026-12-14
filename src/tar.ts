/** Minimal ustar writer: 512-byte header per entry, data padded to 512, two zero blocks at the end. */
const BLOCK = 512;
const enc = new TextEncoder();

function put(buf: Uint8Array, at: number, text: string): void {
  buf.set(enc.encode(text), at);
}

/** Header for a regular file `name` (at most 100 bytes) of `size` bytes; mode 0644, mtime 0. */
export function tarEntry(name: string, size: number): Uint8Array {
  const nameBytes = enc.encode(name);
  if (nameBytes.length === 0 || nameBytes.length > 100) throw new Error("tar entry name must be 1-100 bytes");
  if (!Number.isSafeInteger(size) || size < 0 || size > 0o77777777777) throw new Error("tar entry size out of range");
  const h = new Uint8Array(BLOCK);
  h.set(nameBytes, 0);
  put(h, 100, "0000644\0");
  put(h, 108, "0000000\0"); // uid
  put(h, 116, "0000000\0"); // gid
  put(h, 124, size.toString(8).padStart(11, "0") + "\0");
  put(h, 136, "00000000000\0"); // mtime
  put(h, 148, "        "); // checksum counts as spaces while summing
  h[156] = 0x30; // typeflag '0'
  put(h, 257, "ustar\0");
  put(h, 263, "00");
  let sum = 0;
  for (const b of h) sum += b;
  put(h, 148, sum.toString(8).padStart(6, "0") + "\0 ");
  return h;
}

/** Zero bytes that bring `size` up to a whole number of blocks. */
export function tarPadding(size: number): Uint8Array {
  return new Uint8Array((BLOCK - (size % BLOCK)) % BLOCK);
}

export function tarEnd(): Uint8Array {
  return new Uint8Array(BLOCK * 2);
}
