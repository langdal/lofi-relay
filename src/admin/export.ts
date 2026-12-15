import { uncounted } from "../calls";
import type { Env } from "../env";
import { tarEnd, tarEntry, tarPadding } from "../tar";

const enc = new TextEncoder();

/**
 * One household as a tar stream (the import contract): `manifest.json`, then `records/<id>`
 * (4-byte big-endian version + ciphertext), then `blobs/<hash>`. No devices, tokens or shares.
 * Items are read one at a time and written under backpressure, so memory is one value, not the household.
 */
export function exportHousehold(
  env: Env,
  household: { id: string; app: string; createdAt: string },
): ReadableStream<Uint8Array> {
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  const writer = writable.getWriter();
  // The stream outlives the Worker request, so its calls are counted here, not by the request's tally.
  const raw = uncounted(env);
  const hh = raw.HOUSEHOLD.get(raw.HOUSEHOLD.idFromName(household.id));
  let calls = 0;

  const pump = async () => {
    const manifest = enc.encode(
      JSON.stringify({
        format: "lofi-relay-export",
        version: 1,
        household: { id: household.id, app: household.app, encrypted: true, createdAt: household.createdAt },
        exportedAt: new Date().toISOString(),
      }),
    );
    await writer.write(tarEntry("manifest.json", manifest.length));
    await writer.write(manifest);
    await writer.write(tarPadding(manifest.length));

    let cursor: string | null = null;
    for (;;) {
      calls++;
      const item = await hh.exportNext(cursor);
      if (item === null) break;
      cursor = item.cursor;
      if (item.kind === "record") {
        const size = 4 + item.bytes.byteLength;
        const version = new Uint8Array(4);
        new DataView(version.buffer).setUint32(0, item.version, false);
        await writer.write(tarEntry(`records/${item.name}`, size));
        await writer.write(version);
        await writer.write(item.bytes);
        await writer.write(tarPadding(size));
      } else {
        await writer.write(tarEntry(`blobs/${item.name}`, item.bytes.byteLength));
        await writer.write(item.bytes);
        await writer.write(tarPadding(item.bytes.byteLength));
      }
    }
    await writer.write(tarEnd());
    await writer.close();
    // The exportNext calls plus this one.
    await raw.REGISTRY.get(raw.REGISTRY.idFromName("global")).addRequests(calls + 1);
  };
  // A failed export aborts the stream: the body is truncated WITHOUT the two end-of-archive zero blocks.
  // An importer must therefore require the end marker before trusting the archive.
  pump().catch((e) => writer.abort(e).catch(() => {}));
  return readable;
}
