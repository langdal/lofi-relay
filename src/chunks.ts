/** Values over 1 MiB do not fit one DO SQLite row, so they are stored as 1 MiB chunks. */
export const CHUNK = 1_048_576;

/** Rows a write of `bytes` costs the usage estimate: its chunks, plus the index row and the Registry's. */
export const rowsFor = (bytes: number): number => Math.ceil(bytes / CHUNK) + 2;

// `table` is always a literal from our own code, never request data.
export function writeChunks(sql: SqlStorage, table: string, key: string, bytes: Uint8Array): void {
  sql.exec(`DELETE FROM ${table} WHERE key = ?`, key);
  let seq = 0;
  let at = 0;
  do {
    // Copy: sql.exec wants an ArrayBuffer, not a view onto a larger one.
    sql.exec(`INSERT INTO ${table} (key, seq, data) VALUES (?, ?, ?)`, key, seq++, bytes.slice(at, at + CHUNK).buffer);
    at += CHUNK;
  } while (at < bytes.byteLength);
}

export function readChunks(sql: SqlStorage, table: string, key: string): Uint8Array | null {
  const parts = sql.exec(`SELECT data FROM ${table} WHERE key = ? ORDER BY seq`, key).toArray() as { data: ArrayBuffer }[];
  if (parts.length === 0) return null;
  const out = new Uint8Array(parts.reduce((n, p) => n + p.data.byteLength, 0));
  let at = 0;
  for (const p of parts) {
    out.set(new Uint8Array(p.data), at);
    at += p.data.byteLength;
  }
  return out;
}
