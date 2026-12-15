# lofi-relay wire protocol

This documents what **lofi-relay** implements: an encrypted-only relay that
stores sealed records and ciphertext blobs for local-first apps (Vinsamling,
Prepper). It never reads household contents. The clients are written against
the original Node relay's protocol, and this relay is wire-compatible with it
for encrypted households. This file describes this relay's behaviour, and the
differences from the Node relay are collected in section 11.

- **[ENC]** marks behaviour an encrypted household depends on.
- Every refusal is a bare status with an **empty body** unless this file says
  otherwise. Thrown errors are a 500 with an empty body.

---

## 0. Global conventions

### 0.1 Authentication header

- `Authorization: Bearer <token>`. The scheme is exactly `Bearer`
  (case-sensitive). The header is split on the **first** space only; the rest
  is the token, untrimmed. No header, no space or another scheme means "no
  token".
- A token that is not 43 characters of `[A-Za-z0-9_-]` (the only shape this
  relay issues, section 0.2) is **401** before anything else, the rate-limit
  buckets included, so it costs no Durable Object request. The same holds for
  the token in the bell's subprotocol (section 3).
- The token in this header is the **raw token**. The app's subprotocol prefix
  (`vinsamling.token.`, `prepper.token.`) is never sent in HTTP; it appears
  only in the WebSocket subprotocol (section 3).

### 0.2 Tokens and codes

- Device tokens, member invite codes, household codes and recovery-claim
  tokens are 32 CSPRNG bytes, base64url, unpadded: 43 characters of
  `[A-Za-z0-9_-]`. They are opaque to clients.
- Only `sha256(utf8(token))` is stored, as lowercase hex.
- The **setup code** (`SETUP_CODE` secret) is never written to the database.
  It is compared as `sha256(input) === sha256(SETUP_CODE)` in constant time.
  An unset or empty `SETUP_CODE`, one shorter than 16 characters (after trimming), or one still set to `.dev.vars.example`'s placeholder `replace-with-your-own-long-code`, matches nothing: the relay stays locked.
- A device row carries `id` (UUID), `cellar` (the household id; the wire name
  is `cellar`, never `space`), `label` and `shortId`.
  - `label` is `"bootstrap device"` (from `/bootstrap` and
    `/household-invite/redeem`), `"invited device"` (from `/invite/redeem`) or
    `"recovered device"` (from `/recovery/claim`).
  - `shortId` is 4 characters from `23456789ABCDEFGHJKMNPQRSTUVWXYZ`, unique
    within a household.
- Household ids are chosen by the client (a UUID) and must match
  `^[A-Za-z0-9_-]{1,64}$`; any other id is refused at `/bootstrap` and
  `/household-invite/redeem` as an unknown code would be (401, code not burned).

### 0.3 Request size cap

- 28 MiB (`28*1024*1024`) on any request body except GET/HEAD.
- A declared `Content-Length` above the cap gets **413** before the body is
  read. A streamed body that crosses the cap is also **413**. The 413 has an
  empty body.
- Routes that take a JSON body have a smaller cap, enforced the same way:
  **16 KiB** for the credential and recovery routes (sections 6, 10), **64 KiB**
  for the passkey routes (section 9.2). On a passkey route the rate-limit
  bucket is taken before the body is read; a body that is not a JSON object
  is **400** there.
- Records count toward the household quota (section 2.4), as blobs and
  shares do; a record PUT can be **413** `quota_exceeded`. Blobs and shares
  stop at 95% of the quota (`max - floor(max * 5%)`); only records may use the
  last 5%, so text keeps syncing when photos have filled the household.

### 0.4 Error envelope

- Empty-body refusals: 400, 401, 404, 409, 413 (size), 426, 429.
- JSON refusals: the 412 on records (2.3), the 413 `quota_exceeded` on
  records, blobs and shares (2.4, 4, 5), and a few recovery responses (10).
- JSON responses use `content-type: application/json`. Byte responses use
  `content-type: application/octet-stream`, except blob GET (section 4).
- A rate-limit refusal is **429** with `Retry-After: <seconds>` (at least 1)
  and an empty body.

### 0.5 Rate limiting

A token bucket per key, refilled continuously. State lives in the registry
Durable Object's memory, so it is shared across all Worker instances; it is
not stored, and an eviction of the registry starts every bucket full again. Every key is
prefixed with the client address (`CF-Connecting-IP`), never the token. An IPv6 address counts by
its /64 prefix (`a:b:c:d::/64`), since one host usually holds a whole /64; IPv4, IPv4-mapped forms
and anything that does not parse as IPv6 are used as they come.

1. **Dedicated buckets**, checked before authentication. Exhaustion is **429**.

| key | limit / 60 s | routes |
|---|---|---|
| `setup-secret` | 5 | `POST /bootstrap` and `POST /household-invite` (one shared budget) |
| `/invite/redeem` | 10 | `POST /invite/redeem` |
| `/household-invite/redeem` | 10 | `POST /household-invite/redeem` |
| `/recovery/claim` | 5 | `POST /recovery/claim` |
| `/me` | 60 | `GET /me` |
| `/blobs` | 600 | every `/blobs/*` method |

A missing or malformed token (section 0.1) is 401 before any bucket, and on
`/crypt/records/:id` and `/blobs/:id` a malformed id is 400 before any bucket.
| `/crypt` | 600 | every `/crypt/records` method |
| `admin-setup` | 30 | an admin request that sends `X-Setup-Code`, and `register/verify`'s body `setupCode` |
| `admin-login` | 20 | `POST /admin/api/login/options` and `POST /admin/api/login/verify` (one shared budget) |

2. **The authenticate bucket**: 60 per 60 s per `<ip>:<tag>`, checked before
   the token. **Exhaustion is a 401, not a 429**, because that is what the
   Node relay did. Tags: `/shares` (POST create and PUT), `/invite`,
   `/teardown` (POST, DELETE and `/teardown/accept` share it), `/revoke`,
   `/leave`, `/devices`, `/recovery` (`PUT /recovery/verifier`).

`/crypt` was in this bucket until 2026-12-15 and moved out: opening a household of a few dozen
wines makes ~35 record requests, a household's devices share an address, and a 401 there made the
app treat the relay as empty and stop pushing until its next start. The Node relay made the same
change (home-collection, the same day).

**`/me` must answer 429, never 401, when limited.** A client reads a `/me` 401
as "this device was retracted" and unpairs. (A missing or malformed token is
401 before the bucket: no device holds one, so no device is unpaired by it.) `/me`, `/blobs`, `/capabilities`
and the bell upgrade are not in the 401 bucket.

Public share reads and `POST /shares/:id/ack` are not rate limited.

### 0.6 CORS

- Without `ALLOWED_ORIGINS`, any request `Origin` is echoed. With it set
  (comma-separated origins), only those are.
- When an origin is allowed, **every** response (including 401, 413, 429)
  carries:
  ```
  Access-Control-Allow-Origin: <the request's Origin, never "*">
  Vary: Origin
  Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS
  Access-Control-Allow-Headers: Content-Type, Authorization, If-Match
  Access-Control-Expose-Headers: ETag
  Access-Control-Max-Age: 600
  ```
- `OPTIONS` is answered before routing: **204** if the origin is allowed,
  **403** otherwise (including no `Origin`). `Access-Control-Request-Headers`
  is never echoed.
- Load-bearing: `If-Match` in Allow-Headers (or every record PUT fails its
  preflight), `ETag` in Expose-Headers (or the client reads version 0), and
  `Max-Age` (or every blob GET pays a preflight).
- No credentials mode: `Access-Control-Allow-Credentials` is not sent.
- **`/admin` and `/admin/*` get no CORS headers and no preflight.** They are
  same-origin only (section 9).
- The WebSocket upgrade has no Origin check.

### 0.7 Dispatch order

1. `GET /relay-info`, `GET /admin`.
2. Admin passkey routes, then the admin API (section 9).
3. `/crypt/ws` (section 3).
4. Credential routes (section 6) and the teardown ballot (section 7).
5. `/recovery/*` and `/capabilities` (sections 8, 10).
6. `/crypt/records` (section 2), `/blobs/*` (section 4), `/shares*` (section 5).
7. Anything else: **404**, empty.

There is no `GET /teardown` (the ballot is read through `GET /me`) and no
record DELETE.

---

## 1. State and constants

Credentials, households, codes, the ballot, rate limits, passkeys and usage
counters live in one global **registry** Durable Object. Each household has
its own **household** Durable Object (records, blobs, bell sockets); each share
has its own **share** Durable Object. All storage is SQLite; a single value
over 1 MiB is stored in 1,048,576-byte chunks.

| constant | value |
|---|---|
| Member invite TTL | 24 h |
| Household code TTL | 7 d |
| Share TTL | 7 d (`SHARE_TTL_MS` overrides) |
| Open shares per household | 100 |
| Bell sockets per household | 50 |
| Household quota | 524288000 bytes, 500 MiB, over records, blobs and shares together (`QUOTA_BYTES` overrides); blobs and shares stop at 95% of it |
| Admin session | 12 h |

An unset, empty or non-numeric `QUOTA_BYTES` / `SHARE_TTL_MS` is the default.

A household row is `{id, app, encrypted: true, createdAt, lastActivityAt,
recoveryVerifier}`. A device whose household has no row is refused at `/crypt/*`
and the bell with **409**. Every row on this relay is encrypted.

---

## 2. Records: `/crypt/records` [ENC]

Matches `GET /crypt/records`, `GET /crypt/records/<anything>` and
`PUT /crypt/records/<anything>`; other methods fall through to 404.

Order of checks:
1. Shapes, before any Durable Object call: a missing or malformed token is
   **401**; for per-id routes, the id must match `^[A-Za-z0-9_-]{43}$`, else
   **400**.
2. The `/crypt` bucket (600 per 60 s per address): exhaustion is **429** with `Retry-After`.
   Then auth: an unknown token is **401**.
3. The household must exist, else **409**. This is after auth on purpose.

### 2.1 `GET /crypt/records`

**200** `{"records":[{"id":"<43>","version":<int>}, ...]}`, order unspecified,
`{"records":[]}` when empty.

### 2.2 `GET /crypt/records/:id`

- **200**, raw ciphertext. Headers: `content-type: application/octet-stream`,
  **`etag: <version>`** (the decimal integer, bare, **unquoted, not weak**) and
  `cache-control: no-store, no-transform` so the edge cannot weaken the ETag.
- **404** if the record does not exist.

### 2.3 `PUT /crypt/records/:id`: compare-and-swap

- `If-Match` absent means "create; must not exist". Present: `Number(header)`;
  a non-integer is **400** (`"3"` with quotes, `W/"3"`, `abc`). `If-Match: 0`
  equals an absent header.
- Writes are serialised by the household Durable Object. `current` is the
  stored version (0 if missing). If `current !== expected` the write is
  refused; otherwise `version = current + 1` (a create yields 1).
- **200** `{"version": <new>}`, or **412** `{"version": <current>}` (JSON; the
  version the record is actually at, 0 for a missing record).
- Only an accepted write rings the bell with `{id, version}`; a 412 never does.
- Body any length including 0, up to 28 MiB (a larger one is 413).

### 2.4 Quota

A record PUT whose version matches is then checked against the household
quota, in the same transaction as the write: `used - <this record's stored
size> + body bytes > max` is **413** with the same JSON refusal as a blob
(section 4), and nothing is written. `max` is the full quota here: the last
5% is kept free of blobs and shares for records. `used` is the household's stored record
and blob bytes plus its share bytes, so overwriting a record with one of the
same size always fits, and a version mismatch is still **412** first.

---

## 3. The bell: `GET /crypt/ws` (WebSocket) [ENC]

- The client offers exactly one subprotocol, `<app>.token.<rawToken>`
  (`vinsamling.token.…`, `prepper.token.…`).
- The server accepts the **first** offered entry matching
  `^([a-z][a-z0-9-]*)\.token\.(.+)$` and echoes that exact entry as
  `Sec-WebSocket-Protocol` on the **101**. Any app prefix is accepted, so one
  relay serves several apps; the prefix names the household's `app` the first
  time it is seen.
- Not a WebSocket upgrade, or a method other than GET: **426**. No matching
  entry, a malformed token (checked before any Durable Object call) or an
  unknown token: **401**. Household missing: **409**. A household
  keeps at most 50 open sockets: an upgrade at the cap is accepted and the
  household's oldest socket is closed with **1013** (a refusal would make the
  client retry every 5 s, and the oldest is most likely a phone that left
  without closing).
- Server to client: text frames `{"id": "<record id>", "version": <int>}`,
  sent to **every** open socket of the household (including the writer's own),
  after each accepted record PUT. The client never sends anything: the text
  `ping` is answered with `pong` (the runtime's auto-response, the socket
  stays open), and any other message closes that socket with **1008**.
- Sockets are accepted with the hibernation API, so a household object evicted
  between writes still rings every socket that was open before the eviction.
- Teardown closes every socket of the household. No keepalive is required; a
  missed ring is caught by the client's next session start.

---

## 4. Blobs: `/blobs/:id` [ENC]

Order of checks: a missing or malformed token (**401**) and an `id` not
matching `^[0-9a-f]{64}$` (**400**), both before any Durable Object call; then
the `/blobs` bucket (600/min, **429**), then auth (an unknown token, **401**).

The id is the client's HMAC of the plaintext hash and the bytes are
ciphertext, so the relay cannot and does not check the content hash.

| method | response |
|---|---|
| `GET` | **200**, raw bytes, `cache-control: private, max-age=31536000, immutable` (private: the response is authenticated and must not be kept by a shared cache), no content-type. **404** if missing. |
| `HEAD` | **200** or **404**, no body. |
| `PUT` | **204**, empty. Write-once: an existing id is never overwritten and still answers 204. |
| anything else | **404** |

`PUT` checks the quota first: `used + body bytes > max` is **413** with
`Content-Type: application/json`, `X-Cellar-Quota-Bytes: <remaining>` and
`{"error":"quota_exceeded","usedBytes":<used>,"maxBytes":<max>}`. The incoming
size is counted even when the blob already exists. `used` is the household's
actual stored record and blob bytes plus its share bytes, so deleting reduces it.
For blobs and shares `max` is 95% of the quota (`quota - floor(quota * 5%)`),
and the refusal reports that limit: `maxBytes` is it and the header is what is
left below it. The rest is kept for records (section 2.4).

---

## 5. Shares (one-shot, single wine) [ENC-compatible]

Share ids are 24 CSPRNG bytes, base64url, so 32 characters, and are
capabilities. Valid id shape `^[A-Za-z0-9_-]{32,64}$`; blob name
`^[0-9a-f]{64}$` (the plaintext photo sha256, as the clients send it).

| route | auth | behaviour |
|---|---|---|
| `POST /shares` | yes (`/shares` bucket) | **201** `{"id":"<32>"}`; **409** if the household already has 100 open shares (an acked or expired share frees its place) |
| `GET /shares/:id` | none | **200** payload; **404** if unknown, badly shaped, swept, or no payload yet. Never consumes. |
| `GET /shares/:id/blobs/:hash` | none | **200** or **404** |
| `POST /shares/:id/ack` | none | deletes the share; **always 204** |
| `PUT /shares/:id` | yes | upload the payload (overwrites). **404** if badly shaped (checked before auth), unknown or owned by another household. Quota check as for blobs. **204**. |
| `PUT /shares/:id/blobs/:hash` | yes | upload a photo; bad hash name **400** (after the quota check). **204**. |
| anything else under `/shares` | | **404**: any other method, and any other path shape (a trailing segment, an empty hash, `/shares/:id/blobs` without one) |

Share bytes
count toward the household quota, including overwrites. A share PUT's bytes
are checked and recorded in one registry step before the write (and given
back if the write fails), so parallel share PUTs cannot together pass the
quota. A blob or record PUT running at the same moment is checked in the
household object instead, so the two together may exceed the quota by at most
one request's bytes. A share PUT that loses a race with an ack, the
share's expiry or a teardown (the share is gone after its owner check) is
**404** and stores nothing: the reservation refuses a share whose row is gone,
and the share object refuses a write once it has been wiped. Shares expire after
the share TTL (an alarm in the share object removes them). Teardown removes
every share the household owns.

---

## 6. Credential routes

### 6.1 `POST /bootstrap`: a household's first device

- Bucket `setup-secret` (5/min, shared with `/household-invite`), **429**.
- Body `{"secret": string, "cellar": string, "encrypted": boolean, "app"?: string}`.
  Invalid JSON counts as `{}`.
- **`secret` is a household code** (minted at `/admin` or by
  `POST /household-invite`), not the setup code. A household code is
  single-use.
- **401**: unknown or expired code; `cellar` not matching `^[A-Za-z0-9_-]{1,64}$` (empty included); `cellar` already known (it
  has a household row or any device). The code is not burned.
- **409**: `encrypted` is not exactly `true`. The code is not burned.
- Otherwise the code is spent, a household row is created with `app` (a name
  matching `^[a-z][a-z0-9-]{0,31}$`, else `"unknown"`), and a
  `"bootstrap device"` is added. **200** `{"token":"<43>"}`.

### 6.2 `POST /household-invite`: mint a household code (setup code)

- Bucket `setup-secret`. Body `{"secret": string}`, the **setup code**.
- **401** if it is wrong. **200** `{"code":"<43>"}`, valid 7 days, single use.
  Not bound to an app. The admin page's "Make a household code" does the same
  without this route.

### 6.3 `POST /household-invite/redeem`

- Bucket `/household-invite/redeem` (10/min), **429**.
- Body `{"code", "cellar", "encrypted", "app"?}`. Same outcomes as
  `/bootstrap` (401 / 409 / 200 `{"token"}`).

### 6.4 `POST /invite`: mint a member invite

- Authenticated (`/invite` bucket). **409** if a teardown is pending.
  **200** `{"code":"<43>"}`, valid 24 h.

### 6.5 `POST /invite/redeem`

- Bucket `/invite/redeem` (10/min), **429**. Body `{"code": string}`.
- **401** unknown or expired. **409** the household has a pending teardown
  (checked before the code is spent, so it is not burned). Otherwise the code
  is spent, an `"invited device"` is added and the response is **200**
  `{"token":"<43>","cellar":"<householdId>"}`.

### 6.6 `POST /revoke`

- Authenticated. Body `{"id": "<device uuid>"}`. **404** if the id is not a
  device of the caller's household (the caller may revoke itself). **409** if
  a teardown is pending and the id is another device: a ballot cannot be
  forced by revoking the devices that have not accepted (revoking yourself and
  `/leave` still work). **200** `{}`. If the ballot is now ripe the teardown
  runs before the response.
- A design limit, not a bug: revoking a device does not shut out a person who
  still holds the household's key (its recovery code, or a device that kept
  it). They can claim a new device at `POST /recovery/claim` (section 10.2) and
  replace the verifier with `current` (10.1). Real exclusion means a new
  household, and for the old one the admin's **Reset recovery** (10.3).

### 6.7 `POST /leave`

- Authenticated, body ignored. Deletes the caller's device. **204**. A second
  leave is 401, which the client treats as success. Runs the teardown if ripe.

### 6.8 `GET /devices`

- Authenticated. **200** `{"devices":[{"id","shortId","label"}]}`, the
  caller's household only.

### 6.9 `GET /me`

- Bucket `/me` (60/min, **429**), then auth. **401** is the client's only
  revocation signal.
- **200** `{"shortId":"ABCD"}`. With a teardown pending it also carries
  `"teardown":{"proposedAt","proposedByShortId","proposedByLabel","youAccepted","devices":[{"shortId","label","accepted"}]}`.

---

## 7. Teardown ballot

All routes are authenticated through the `/teardown` bucket (401 on
exhaustion).

| route | behaviour |
|---|---|
| `POST /teardown` | **409** if a proposal exists. Otherwise creates the ballot with the proposer accepted and deletes every outstanding member invite of the household. **200** `{"complete": <ripe>}`. |
| `DELETE /teardown` | withdraw. **200** `{}`, or **404** if none. |
| `POST /teardown/accept` | **404** with no proposal; otherwise idempotently accepts. **200** `{"complete": <ripe>}`. |

A ballot is **ripe** when every current device of the household has accepted
(stale ids of retracted devices are harmless). It is re-checked after
`/revoke` (of the caller itself, while a ballot is pending), `/leave` and the
admin's device removal. When ripe the teardown runs before the response: the
household's records, blobs and sockets are wiped, its shares are removed (each
share's registry row right after its contents, so a retry resumes where a
crashed run stopped), then its credentials, invites, ballot and household row
are deleted (credentials last, so a crash leaves a redo that is idempotent),
and finally the household's records and blobs are wiped once more, so a write
that arrived between the first wipe and the credential delete does not
survive. The caller's own token
stops working even though the response is a 200 `complete: true`.

---

## 8. `GET /relay-info` and `GET /capabilities`

- `GET /relay-info`, unauthenticated, **200**:
  `{"relay":"lofi-relay","version":"<semver>","encryptedOnly":true,"recoveryClaim":true}`.
  A client uses it to recognise this kind of relay before attaching.
- `GET /capabilities`, authenticated (not in the 401 bucket), **200**:
  `{"aiReview":false,"aiLabelRead":false,"aiIdentityRead":false,"aiRecipeRead":false,"encryptedOnly":true,"recoveryClaim":true}`.
- There are no AI routes, no `/sync` and no static hosting: those paths are 404.

---

## 9. Admin: `/admin`

Same-origin only (no CORS headers). `GET /admin` (or `/admin/`) returns the
page. Everything else is JSON, and every `/admin/api/*` response carries
`Cache-Control: no-store`.

### 9.1 Credentials accepted

- A **setup code** in header `X-Setup-Code` (throttled 30/min per address,
  429), or
- a **session cookie** `__Host-lofi_admin` (`HttpOnly; Secure;
  SameSite=Strict; Path=/`, no `Domain`, 12 h) obtained by passkey sign-in.
  The `__Host-` prefix makes browsers refuse it unless it is set exactly so,
  which keeps another subdomain from setting or shadowing it.
- Every non-GET admin request, including passkey management, must also send
  `X-Admin: 1`, else **401**.
- **`X-Setup-Code` keeps full admin access after a passkey exists.** This is
  deliberate: the setup code can always register a new passkey, so refusing it
  elsewhere would add no security, and scripts (the E2E helpers) use it. To
  shut a leaked code out, change `SETUP_CODE`.

### 9.2 Passkeys (`/admin/api/…`)

| route | auth | behaviour |
|---|---|---|
| `POST /admin/api/passkeys/register/options` | setup code (header `X-Setup-Code`) | WebAuthn registration options (resident key, user verification required). Issues a 5-minute challenge. |
| `POST /admin/api/passkeys/register/verify` | setup code in body `setupCode` | verifies and stores the passkey; body `{response, name?, setupCode}`. **200** `{"id","name"}`. |
| `POST /admin/api/login/options` | none (20/min) | authentication options plus `hasPasskeys`. Writes nothing to storage. |
| `POST /admin/api/login/verify` | none (20/min) | verifies; **200** `{"ok":true}` with the session cookie. |
| `POST /admin/api/logout` | cookie | **204**, clears the cookie. |
| `GET /admin/api/passkeys` | session or setup code | `{"passkeys":[…]}` |
| `DELETE /admin/api/passkeys/:id` | session or setup code | **204** / **404** (also for a malformed `%` escape). Sessions already issued expire on their own. |

Challenges are single use, bound to their kind (a registration challenge
cannot sign in) and expire after 5 minutes. They are held in the registry's
memory, not stored, so the unauthenticated `login/options` writes no row; a
registry eviction forgets them, and a sign-in that straddles one fails with
**401** and must be retried.

The relying party id is the request hostname and the expected origin is the
request origin.

### 9.3 Admin API (`/admin/api/…`)

| route | behaviour |
|---|---|
| `GET /admin/api/households` | `{"households":[{id, app, createdAt, lastActivityAt, devices:[{id, shortId, label, createdAt}], recoveryVerifier: boolean, teardownPending: boolean, bytes:{records, blobs, shares}}]}`. Never contents. |
| `POST /admin/api/household-codes` | **200** `{"code","expiresAt"}` (ms), valid 7 days. |
| `GET /admin/api/usage` | `{"estimate":true, "day", "requests", "rowsWritten", "limits":{"requests":100000,"rowsWritten":100000,"storageBytes":5368709120}, "storageBytes"}`. The relay's own batched count for the current UTC day; an estimate, not Cloudflare's figure. `requests` counts **Durable Object requests**, which is what the free plan's daily request limit meters: every call the Worker makes to a Durable Object, plus alarms. A record GET is 2, a record PUT 3, a blob PUT 3, `/me` 1, a bell connection 2. A refused request may count a call it did not make; the figure errs high, never low. (Plain Worker requests, such as CORS preflights and `/relay-info`, have their own limit and are not counted.) |
| `DELETE /admin/api/households/:id` | runs the teardown. **204**; **404** if unknown, or if an id segment is a malformed `%` escape (every `:id` below too). |
| `DELETE /admin/api/households/:id/devices/:deviceId` | **204** / **404**. Runs the teardown if that makes the ballot ripe. |
| `DELETE /admin/api/households/:id/recovery-verifier` | forgets the household's recovery proof. **204**. |
| `GET /admin/api/households/:id/export` | the household as a tar stream (section 9.4). |

### 9.4 Export archive

`GET /admin/api/households/:id/export` answers `200`,
`content-type: application/x-tar`, `content-disposition: attachment;
filename="<app>-<id>.tar"`, `cache-control: no-store`. It is a ustar archive
streamed one item at a time:

1. `manifest.json`:
   `{"format":"lofi-relay-export","version":1,"household":{"id","app","encrypted":true,"createdAt"},"exportedAt":"<ISO>"}`.
2. `records/<43-char id>`: 4-byte big-endian version followed by the sealed
   ciphertext (the same layout the Node relay keeps on disk).
3. `blobs/<64-hex id>`: the sealed bytes.
4. Two zero blocks (the end-of-archive marker).

The archive contains **no device rows, tokens, token hashes, shares or
recovery verifier**: an archive is not a credential. Every device comes back
through recovery on the target relay. If the export fails mid-way the body is
truncated **without** the end marker, so an importer must require it before
trusting the archive.

---

## 10. Recovery with the recovery code alone

The apps derive a **recovery proof key** from the household's master secret
(an independent derivation; it decrypts nothing). The relay stores only
`sha256(proofKey)` (the **verifier**), so it holds nothing from which a
record, id or blob key can be derived. Verifiers are unique across
households.

### 10.1 `PUT /recovery/verifier`

- Authenticated (`/recovery` bucket, 401 on exhaustion). Body
  `{"verifier": "<43>", "current"?: "<43>"}`: each a 32-byte value as 43
  unpadded base64url characters, else **400**.
- Create-only. No verifier stored: **201**. The same verifier already stored:
  **204** (idempotent). A different one already stored: only if `current` is
  the old **proof key** (its sha256 must equal the stored verifier), then
  **200**; otherwise **409** `{}`. **409** also if another household holds
  this verifier.
- Why create-only: a member device holding a wrong key must not be able to
  overwrite the household's recovery proof on every start.

### 10.2 `POST /recovery/claim`

- Bucket `/recovery/claim`: 5 per minute per address, **429**. Per address
  only, deliberately: a claim names no household until its key matches a
  verifier, and guessing a 256-bit key is hopeless, so a per-household limit
  would have nothing to count against.
- Body `{"key": "<43>"}`, the proof key itself. Not 43 chars or not 32 bytes:
  **400**.
- **401** if no household's verifier equals `sha256(key)`. Nothing is minted.
- **409** if that household has a pending teardown. Nothing is minted.
- **200** `{"token":"<43>","cellar":"<householdId>"}`: a new
  `"recovered device"`. The client then reads the sealed recovery pointer
  from `/crypt/records` and carries on as in a normal recovery.

### 10.3 Admin reset

`DELETE /admin/api/households/:id/recovery-verifier` forgets the verifier; the
next device to register one becomes the new recovery proof.

---

## 11. Differences from the Node relay

- Encrypted households only: `/bootstrap` and `/household-invite/redeem` with
  `encrypted !== true` are **409** (code not burned). No `/sync`, no plaintext
  blob checks, no AI routes, no static hosting of the app.
- `/bootstrap` takes a **household code** in `secret`, not a setup secret. The
  setup code is never spent and never re-armed; it authorises
  `/household-invite`, passkey registration and the admin API.
- Optional `app` on `/bootstrap` and `/household-invite/redeem`; the bell
  subprotocol also names the app. An older client's household is `"unknown"`
  until its first bell connection.
- New routes: `GET /relay-info`, `PUT /recovery/verifier`,
  `POST /recovery/claim`, `/admin*`.
- `/capabilities` is the all-false body (plus `encryptedOnly`,
  `recoveryClaim`).
- Rate-limit state is shared across Worker instances, in the registry's
  memory (an eviction resets it); the Node relay's buckets are per process.
- The quota is the measured storage (records, blobs and shares), so it falls
  when data is removed; the Node relay's in-memory figure only drifted up, and
  it did not count records.
- Share expiry is a per-share alarm, not an hourly sweep.
- CORS echoes any origin unless `ALLOWED_ORIGINS` is set.
