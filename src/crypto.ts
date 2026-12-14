const SHORT_ID_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const SHORT_ID_LENGTH = 4;
const SHORT_ID_ATTEMPTS = 100;

function toBase64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** 32 CSPRNG bytes, base64url unpadded (43 chars). */
export function randomToken(): string {
  return toBase64url(crypto.getRandomValues(new Uint8Array(32)));
}

/** 24 CSPRNG bytes, base64url unpadded (32 chars): a share id. */
export function randomShareId(): string {
  return toBase64url(crypto.getRandomValues(new Uint8Array(24)));
}

/** Lowercase hex sha256 of the UTF-8 text. */
export async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

export async function sha256Base64url(bytes: Uint8Array): Promise<string> {
  return toBase64url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

/** Strict, canonical, unpadded base64url decode; null for anything else. */
export function base64urlToBytes(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  // Canonical only: a final character with stray low bits decodes to the same bytes as another string.
  return toBase64url(bytes) === s ? bytes : null;
}

/** 4 uniform chars from the no-lookalike alphabet, not in `taken`. Throws after 100 attempts. */
export function randomShortId(taken: Set<string>): string {
  const limit = 256 - (256 % SHORT_ID_ALPHABET.length); // rejection sampling: no modulo bias
  for (let attempt = 0; attempt < SHORT_ID_ATTEMPTS; attempt++) {
    let id = "";
    while (id.length < SHORT_ID_LENGTH) {
      for (const b of crypto.getRandomValues(new Uint8Array(8))) {
        if (b < limit && id.length < SHORT_ID_LENGTH) id += SHORT_ID_ALPHABET[b % SHORT_ID_ALPHABET.length];
      }
    }
    if (!taken.has(id)) return id;
  }
  throw new Error("short id space exhausted");
}

/** Constant-time compare of two hex strings; unequal lengths are simply unequal. */
export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
