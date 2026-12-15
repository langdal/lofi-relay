import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { prepay } from "../calls";
import { base64urlToBytes, randomToken, sha256Hex } from "../crypto";
import type { Env } from "../env";
import { clientIp, empty, json, readBody, tooMany } from "../http";
import { adminAuth, cookie, SESSION_COOKIE, setupCodeMatches } from "./auth";

/** The cryptographic half of WebAuthn, behind a hook so tests can run without a real authenticator. */
export const webauthn = {
  verifyRegistration: verifyRegistrationResponse,
  verifyAuthentication: verifyAuthenticationResponse,
};

const PREFIX = "/admin/api/";
const RP_NAME = "lofi-relay";
const CHALLENGE_TTL_MS = 5 * 60_000;
const SESSION_TTL_S = 12 * 3600;
const MAX_NAME = 60;

const registry = (env: Env) => env.REGISTRY.get(env.REGISTRY.idFromName("global"));

/** A WebAuthn response is a few KiB; nothing larger is read into memory. */
const MAX_BODY = 64 * 1024;

/** The JSON object body, or the refusal: 413 over MAX_BODY (counted as it streams), 400 for anything but a JSON object. */
async function bodyOf(req: Request): Promise<Record<string, unknown> | Response> {
  const raw = await readBody(req, MAX_BODY);
  if (raw === "too-large") return empty(413);
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(raw));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : empty(400);
  } catch {
    return empty(400);
  }
}

/** The challenge the browser signed, read from the clientDataJSON it sent. Null when the response is malformed. */
function challengeOf(response: unknown): string | null {
  try {
    const raw = (response as { response?: { clientDataJSON?: unknown } }).response?.clientDataJSON;
    if (typeof raw !== "string") return null;
    const bytes = base64urlToBytes(raw);
    if (!bytes) return null;
    const c = (JSON.parse(new TextDecoder().decode(bytes)) as { challenge?: unknown }).challenge;
    return typeof c === "string" ? c : null;
  } catch {
    return null;
  }
}

/** The admin-setup bucket, shared with adminAuth's: the setup code is the brute-forceable door. */
async function setupBucket(req: Request, env: Env): Promise<Response | null> {
  const l = await registry(env).limit(`${clientIp(req)}:admin-setup`, 30, 60_000, prepay(env, 1));
  return l.ok ? null : tooMany(l.retryAfterMs);
}

/** Setup-code check for registration options (the code is a header), throttled by setupBucket. */
async function setupCodeOk(req: Request, env: Env, code: unknown): Promise<Response | "ok"> {
  if (typeof code !== "string") return empty(401);
  const hit = await setupBucket(req, env);
  if (hit) return hit;
  return (await setupCodeMatches(env, code)) ? "ok" : empty(401);
}

function sessionCookie(token: string, maxAge: number): string {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

/** Passkey registration, login, logout and the passkey list. Null for paths it does not own. */
export async function handlePasskeys(req: Request, env: Env): Promise<Response | null> {
  const url = new URL(req.url);
  const { pathname } = url;
  if (!pathname.startsWith(PREFIX)) return null;
  const route = pathname.slice(PREFIX.length);
  const m = req.method;
  const reg = registry(env);
  const rpID = url.hostname;
  const origin = url.origin;

  const mutating = ["POST", "DELETE"].includes(m);
  const own =
    (m === "POST" && ["passkeys/register/options", "passkeys/register/verify", "login/options", "login/verify", "logout"].includes(route)) ||
    (m === "GET" && route === "passkeys") ||
    (m === "DELETE" && route.startsWith("passkeys/") && !route.slice(9).includes("/"));
  if (!own) return null;
  // Same-origin JS sets this; a cross-site form post cannot.
  if (mutating && req.headers.get("X-Admin") !== "1") return empty(401);

  if (route === "passkeys/register/options") {
    const ok = await setupCodeOk(req, env, req.headers.get("X-Setup-Code"));
    if (ok !== "ok") return ok;
    const options = await generateRegistrationOptions({
      excludeCredentials: (await reg.listPasskeys()).map((p) => ({ id: p.id })),
      rpName: RP_NAME,
      rpID,
      userName: "admin",
      userID: new Uint8Array(new TextEncoder().encode("lofi-relay-admin")),
      attestationType: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
    });
    await reg.putChallenge(options.challenge, "register", CHALLENGE_TTL_MS);
    return json(options);
  }

  if (route === "passkeys/register/verify") {
    // The code is in the body, so the bucket is taken before the body is read.
    const hit = await setupBucket(req, env);
    if (hit) return hit;
    const body = await bodyOf(req);
    if (body instanceof Response) return body;
    if (typeof body.setupCode !== "string" || !(await setupCodeMatches(env, body.setupCode))) return empty(401);
    const challenge = challengeOf(body.response);
    if (!challenge || !(await reg.consumeChallenge(challenge, "register"))) return empty(401);
    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, MAX_NAME) : "passkey";
    let result;
    try {
      result = await webauthn.verifyRegistration({
        response: body.response as never,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch {
      return empty(401);
    }
    if (!result.verified || !result.registrationInfo) return empty(401);
    const { id, publicKey, counter } = result.registrationInfo.credential;
    await reg.addPasskey(id, publicKey.slice().buffer as ArrayBuffer, counter, name);
    return json({ id, name });
  }

  if (route === "login/options") {
    // Unauthenticated: throttled per address (sharing login/verify's bucket); the challenge is held in Registry memory, no row.
    const l = await reg.limit(`${clientIp(req)}:admin-login`, 20, 60_000, prepay(env, 1));
    if (!l.ok) return tooMany(l.retryAfterMs);
    const options = await generateAuthenticationOptions({ rpID, userVerification: "required" });
    await reg.putChallenge(options.challenge, "login", CHALLENGE_TTL_MS);
    // Whether any passkey exists decides which form the page shows before sign-in; it is not a secret worth a round trip.
    return json({ ...options, hasPasskeys: (await reg.listPasskeys()).length > 0 });
  }

  if (route === "login/verify") {
    const l = await reg.limit(`${clientIp(req)}:admin-login`, 20, 60_000, prepay(env, 1));
    if (!l.ok) return tooMany(l.retryAfterMs);
    const body = await bodyOf(req);
    if (body instanceof Response) return body;
    const challenge = challengeOf(body.response);
    if (!challenge || !(await reg.consumeChallenge(challenge, "login"))) return empty(401);
    const id = (body.response as { id?: unknown }).id;
    const stored = typeof id === "string" ? await reg.passkey(id) : null;
    if (!stored) return empty(401);
    let result;
    try {
      result = await webauthn.verifyAuthentication({
        response: body.response as never,
        expectedChallenge: challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        credential: { id: stored.id, publicKey: new Uint8Array(stored.publicKey), counter: stored.counter },
        requireUserVerification: true,
      });
    } catch {
      return empty(401);
    }
    if (!result.verified) return empty(401);
    await reg.setPasskeyCounter(stored.id, result.authenticationInfo.newCounter);
    const token = randomToken();
    await reg.createSession(await sha256Hex(token), SESSION_TTL_S * 1000);
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token, SESSION_TTL_S), "Cache-Control": "no-store" });
  }

  if (route === "logout") {
    const token = cookie(req, SESSION_COOKIE);
    if (token) await reg.deleteSession(await sha256Hex(token));
    return empty(204, { "Set-Cookie": sessionCookie("", 0) });
  }

  // The list and removal need an ordinary admin credential: a session or the setup code.
  const denied = await adminAuth(req, env);
  if (denied !== "ok") return denied;
  if (m === "GET") return json({ passkeys: await reg.listPasskeys() });
  // Removing a passkey does not end the sessions it created; they expire on their own within 12 h.
  let id: string;
  try {
    id = decodeURIComponent(route.slice(9));
  } catch {
    return empty(404);
  }
  return (await reg.deletePasskey(id)) ? empty(204) : empty(404);
}
