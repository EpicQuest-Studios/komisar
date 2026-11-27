# Account & credential management

How end users and the relying party (RP) manage sign-in methods on an existing
Komisar account: enrolling additional passkeys, setting or resetting passwords,
verifying an email address, passwordless email sign-in, recovering an account,
revoking passkeys, and erasing an account.

The authoritative contract is [openapi/openapi.yaml](../openapi/openapi.yaml).
This document covers the account lifecycle only — registration, sign-in,
invites, and RBAC are covered in the [README](../README.md).

## Authentication surfaces

Credential management is deliberately split across four trust levels. Nothing
on this surface accepts more than one kind of authority:

| Actor | Credential | Endpoints |
| --- | --- | --- |
| End user (browser, inline) | WebAuthn ceremony or emailed one-time code — no account credential required | `POST /v1/inline/*` (CORS-allowlisted, PKCE + `bindToken` bound) |
| End user (step-up) | `Authorization: Bearer <id_token>` — a valid, unexpired ES256 id_token | `/v1/inline/credentials/add/options`, `/v1/inline/password/set`, `/v1/inline/email/verify/start`, `/v1/inline/account/*` |
| RP backend (on behalf of a user) | `client_id` + `client_secret` (JSON body or HTTP Basic) plus the user's pairwise `sub` | `/v1/inline/password/set`, `/v1/inline/email/verify/start`, `POST /v1/token` |
| Operator | `Authorization: Bearer <OPERATOR_TOKEN>` | `GET /v1/users/:sub/credentials`, `DELETE /v1/users/:sub/credentials/:credentialId`, `DELETE /v1/users/:sub`, and the rest of the management surface |

- The RP `CLIENT_ID`/`CLIENT_SECRET` pair does **not** authorize operator
  endpoints, and `OPERATOR_TOKEN` is never accepted on `/v1/inline/*`.
- `id_token`s expire 120 seconds after issue, so "recent id_token" requirements
  are normally enforced by the token's own expiry. The destructive
  self-service endpoints (`DELETE /v1/inline/account/credentials/:credentialId`,
  `POST /v1/inline/account/recovery-codes/rotate`, `DELETE /v1/inline/account`)
  additionally require a **fresh** `auth_time` claim — at most 900 seconds
  old — and answer `403 reauth_required` when it is stale, so step-up is a
  fresh inline sign-in whose code is exchanged for a new id_token.
- `sub` is always the pairwise subject from the id_token (stable for this
  deployment/client pair, unlinkable elsewhere). Operators can resolve it with
  `GET /v1/users` or `GET /v1/users/resolve?identifier=…`.

## Ceremony conventions

- Init endpoints (`*/options`, `*/start`) accept `client_id`, `redirect_uri`,
  `code_challenge` plus optional `state`, `nonce`, `action_context`, `actor`,
  `device_name`, `invite_token`, `pow`. CamelCase aliases (`clientId`,
  `redirectUri`, `codeChallenge`, `recoveryCode`, `actionContext`, `deviceName`,
  `revokeExisting`, `inviteToken`) are normalized to the snake_case fields.
- Verify endpoints accept `{ requestId, bindToken, response }`. The
  `bindToken` ties the verify call to the browser that opened the ceremony;
  server-side ceremony state expires after 5 minutes (`410 expired`).
- A completed ceremony returns a one-time `code` and a `redirect` URL. The RP
  backend exchanges the code at `POST /v1/token` (with `code_verifier`,
  `client_id`, `client_secret`, `redirect_uri`) for an ES256 `id_token`
  (`{ id_token, assertion, token_type: "Bearer", expires_in: 120 }`).
- Errors share the `{ "error": { "code", "message" } }` envelope; `429`
  responses carry `Retry-After`. When `POW_ENABLED` covers a flow, `403
  pow_required`/`pow_invalid` envelopes embed a fresh single-use challenge to
  solve and resubmit in the `pow` field.
- Request bodies are limited to 64 KiB (`413 payload_too_large`), and a global
  per-IP limiter caps `/v1/*` at 30 req/min for browser-callable paths and
  300 req/min for server-to-server paths, before any per-route limits below.

## 1. Adding another passkey

`POST /v1/inline/credentials/add/options` and
`POST /v1/inline/credentials/add/verify` enroll an additional passkey on an
existing account — the "I also want to sign in on my phone" flow. No recovery
code is involved and recovery codes are **not** rotated. One server-side
request carries the ceremony through two phases; `device_name` passed at
options time is stored on the new credential.

### Default flow: prove an existing passkey first

```
POST /v1/inline/credentials/add/options      → request options  (assert phase)
POST /v1/inline/credentials/add/verify       → creation options (stage=create, rotated bindToken)
POST /v1/inline/credentials/add/verify       → enrolled         (stage=complete, code)
```

**Step 1 — options.** Request body is the standard `InlineInit`
(`client_id`, `redirect_uri`, `code_challenge`, optional `device_name`,
`state`, `nonce`, `action_context`, `actor`, `pow` — gated by the `login`
proof-of-work flow group when `POW_ENABLED`). With no `Authorization`
header the response is `201`:

```json
{ "requestId": "…", "bindToken": "…", "options": { /* WebAuthn request options */ } }
```

**Step 2 — verify, assert phase.** Send `{ requestId, bindToken, response }`
where `response` is the `navigator.credentials.get()` assertion JSON made with
an already-enrolled passkey. On success (`200`):

```json
{
  "ok": true,
  "stage": "create",
  "requestId": "…",
  "bindToken": "…",           // rotated — required for the next call
  "options": { /* WebAuthn creation options */ }
}
```

The `bindToken` is rotated in the same transaction; the phase-2 verify **must**
use the rotated token. The creation options already carry the account's
existing passkeys in `excludeCredentials` so the same authenticator cannot be
enrolled twice (a race or stale client still fails with `400 credential_exists`).

**Step 3 — verify, create phase.** Send `{ requestId, bindToken, response }`
with the `navigator.credentials.create()` attestation JSON and the rotated
`bindToken`. On success (`200`):

```json
{ "ok": true, "stage": "complete", "acr": "urn:komisar:acr:passkey", "code": "…", "state": "…", "redirect": "…" }
```

The minted `code` doubles as a fresh sign-in on the same pairwise `sub` —
exchange it at `/v1/token` as usual.

### Shortcut flow: bearer id_token

When the user authenticated with a non-passkey method (e.g. a password-first
account when `PASSWORD_AUTH_ENABLED=true`), pass a recent id_token at options
time to skip the assert phase entirely:

```bash
curl -X POST http://localhost:3000/v1/inline/credentials/add/options \
  -H "content-type: application/json" \
  -H "authorization: Bearer $ID_TOKEN" \
  -d '{"client_id":"default","redirect_uri":"https://rp.example/callback",
       "code_challenge":"…","device_name":"Work laptop"}'
# → 201 { "requestId", "bindToken", "options": { /* creation options */ }, "stage": "create" }
```

Any valid bearer id_token whose `sub` resolves to an active user skips straight
to the create phase; an invalid or expired token returns `401 unauthorized`.
There is no RP-credentials mode for this endpoint — the only on-behalf-of
alternative is proving a passkey inline.

### SDK

```ts
import { addCredentialInline } from "http://localhost:3000/v1/elements.js";

await addCredentialInline({
  apiUrl: "http://localhost:3000",
  clientId: "default",
  redirectUri: "https://rp.example/callback",
  deviceName: "Work laptop", // optional
  idToken: idToken,          // optional; skips the assert phase
});
// → { code, codeVerifier, state, nonce, redirect }
```

## 2. Setting, changing, and resetting a password

All `/v1/inline/password/*` endpoints require `PASSWORD_AUTH_ENABLED=true` and
otherwise return `404 feature_disabled`. Password strength is enforced against
`PASSWORD_MIN_LENGTH` (`400 password_too_weak`). Passwords and hashes are never
logged or returned.

### Set or change — `POST /v1/inline/password/set`

Upserts the account's single password credential; passkeys on the account are
untouched, so the same `sub` can then sign in with either method. Optionally
sets the canonical lowercase `username` (`^[a-z0-9_.-]{3,32}$`; `409
username_taken`).

Two authentication modes:

**End-user self-service** — `Authorization: Bearer <id_token>`. The `sub` body
field is optional and, when present, must equal the token's subject (`403
forbidden` on mismatch):

```bash
curl -X POST http://localhost:3000/v1/inline/password/set \
  -H "content-type: application/json" \
  -H "authorization: Bearer $ID_TOKEN" \
  -d '{"password":"new-long-password","username":"alice"}'
# → 200 { "ok": true, "sub": "…", "username": "alice", "password_set": true }
```

**RP on behalf of a user** — `client_id`/`client_secret` in the JSON body or
HTTP Basic auth, plus a required `sub`. Missing `sub` → `400 bad_request`, bad
credentials → `401 invalid_client`, unknown/inactive user → `404 not_found`:

```bash
curl -X POST http://localhost:3000/v1/inline/password/set \
  -H "content-type: application/json" \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d '{"sub":"…pairwise sub…","password":"new-long-password"}'
```

Setting a password does not revoke passkeys, rotate recovery codes, or
invalidate in-flight ceremonies. Because id_tokens live 120 seconds, a
self-service password change must be preceded by a fresh sign-in ceremony —
the step-up pattern in section 5 applies.

### Reset — `POST /v1/inline/password/reset/start` → `/confirm`

A verified-email reset flow for users who forgot their password. Both endpoints
are unauthenticated and anti-enumeration.

**Start.** Body: `{ "email": "…", "pow": "…" }` (`pow` only when the
`password` flow group is protected). Always returns `202 { "ok": true }` for
well-formed requests, whether or not the address is known. When an **active**
user owns that **verified** email, a one-time `prt_…` token is stored as a
SHA-256 hash (TTL `EMAIL_VERIFICATION_TTL_SECONDS`) and delivered through the
configured `EmailProvider`.

```bash
curl -X POST http://localhost:3000/v1/inline/password/reset/start \
  -H "content-type: application/json" \
  -d '{"email":"alice@example.com"}'
# → 202 { "ok": true }
```

**Confirm.** Body: `{ "email": "…", "token": "prt_…", "password": "…" }`.
Atomically consumes the `password_reset` challenge — it must match the
normalized email and belong to an active user still holding that verified
address — then upserts the password credential and **invalidates all
in-flight authorization codes and pending/approved ceremonies** for the user
(`revokePendingAuthStateForUser`), so a reset cannot race a queued sign-in.

```bash
curl -X POST http://localhost:3000/v1/inline/password/reset/confirm \
  -H "content-type: application/json" \
  -d '{"email":"alice@example.com","token":"prt_…","password":"new-long-password"}'
# → 200 { "ok": true, "password_reset": true }
# → 400 { "error": { "code": "invalid_code", … } } on a bad/expired token
```

Delivery note: reset email goes through `EMAIL_PROVIDER` (`console` or
`webhook`). With `EMAIL_PROVIDER=disabled` the challenge is stored but nothing
is delivered. `EMAIL_AUTH_ENABLED` is **not** required for password reset —
the gate is `PASSWORD_AUTH_ENABLED` alone.

## 3. Email verification and passwordless email sign-in

All `/v1/inline/email/*` endpoints require `EMAIL_AUTH_ENABLED=true` and
otherwise return `403 feature_disabled`. Tokens are one-time, purpose-scoped
(`verify_email` vs `email_login`), stored only as SHA-256 hashes, and expire
after `EMAIL_VERIFICATION_TTL_SECONDS`.

### Verify an email — `POST /v1/inline/email/verify/start` → `/confirm`

Verifying writes `email` + `email_verified_at` onto the user row, which makes
the address usable for password login, password reset, and email OTP login.
Unverified email is never used to link identities; if another user already
owns the verified address the request fails with `409 conflict`.

**Start.** Body: `{ "email": "…" }` plus an authentication mode:

- `Authorization: Bearer <id_token>` — link the address to the signed-in user.
- RP credentials (`client_id`/`client_secret` body or Basic) plus `sub` — RP
  on behalf of a user (`400 bad_request` without `sub`, `404 not_found` for an
  unknown/inactive subject).
- No credentials — the unauthenticated resend path. It only re-sends when a
  pending `verify_email` challenge already exists for that address (the normal
  post-registration resend); this is the only branch gated by `pow` when the
  `email` flow group is protected. Unknown or already-verified addresses get a
  generic `202` — no enumeration signal.

In every case a fresh `evt_…` token is dispatched for a resolved target and the
response is `202 { "ok": true }`.

**Confirm.** Body: `{ "email": "…", "token": "evt_…" }` — no authentication;
the token itself is the authority. Atomically consumes the challenge and marks
the email verified:

```bash
curl -X POST http://localhost:3000/v1/inline/email/verify/confirm \
  -H "content-type: application/json" \
  -d '{"email":"alice@example.com","token":"evt_…"}'
# → 200 { "ok": true, "email": "alice@example.com", "email_verified": true }
# → 400 invalid_code | 409 conflict (verified elsewhere)
```

### Passwordless email OTP login — `POST /v1/inline/email/login/start` → `/confirm`

**Start.** Body: `{ "email", "redirect_uri", "code_challenge", "state"?,
"nonce"?, "pow"? }` — the same allowlisted `redirect_uri`/Origin and PKCE rules
as passkey ceremonies. Always `202 { "ok": true }` for well-formed requests; an
`eml_…` code is dispatched only when an active user owns that verified email.

**Confirm.** Body: `{ "token": "eml_…", "redirect_uri", "code_challenge",
"state"?, "nonce"? }` — note there is no `email` field; the token identifies
the user. Consumes the challenge atomically and mints the usual authorization
code:

```json
{ "ok": true, "acr": "urn:komisar:acr:email", "code": "…", "state": "…", "redirect": "…", "redirect_uri": "…" }
```

Exchange the `code` at `/v1/token` with the matching `code_verifier` and
`redirect_uri`. The resulting id_token carries `acr=urn:komisar:acr:email` and
`amr=["otp"]` on the account's unchanged pairwise `sub`.

## 4. Account recovery with recovery codes

Registration and every completed recovery mint exactly ten single-use
`pkr-XXXXXXXX-XXXXXXXX` recovery codes, returned once in `recoveryCodes`. They
are stored only as HMAC digests and are the offline path back into an account
when every authenticator is lost.

**Options — `POST /v1/inline/recover/options`.** Standard `InlineInit` plus a
required `recovery_code` and optional `revoke_existing` (default `true`):

```bash
curl -X POST http://localhost:3000/v1/inline/recover/options \
  -H "content-type: application/json" \
  -d '{"client_id":"default","redirect_uri":"https://rp.example/callback",
       "code_challenge":"…","recovery_code":"pkr-…","device_name":"New laptop"}'
# → 201 { "requestId", "bindToken", "options": { /* creation options */ } }
# → 400 invalid_code when the code is invalid or already used
```

The code is validated up front (HMAC lookup + active-user check) but consumed
only inside the verify transaction, so an abandoned ceremony does not burn the
code. The returned creation options exclude the account's existing credentials.

**Verify — `POST /v1/inline/recover/verify`.** `{ requestId, bindToken,
response }` with the new attestation. One transaction then:

1. consumes the presented recovery code,
2. enrolls the replacement passkey (with the optional `device_name`),
3. **revokes every pre-existing credential** unless `revoke_existing: false`
   was passed at options time — a lost or stolen passkey can no longer sign in,
4. consumes all remaining recovery codes and mints a fresh set of ten,
5. mints the one-time authorization `code`.

```json
{ "ok": true, "acr": "urn:komisar:acr:passkey", "code": "…", "state": "…",
  "redirect": "…", "recoveryCodes": ["pkr-…", "… (10 total)"] }
```

`revoke_existing: false` exists for intentionally keeping other authenticators
(e.g. recovery used on a new device while the old ones are still trusted). For
simply adding a device while a passkey is still available, prefer the
`/v1/inline/credentials/add/*` ceremony — it never revokes credentials and
never rotates recovery codes.

## 5. Listing, revoking, and erasing credentials

### The operator credential-management surface

These endpoints accept **only** `Authorization: Bearer <OPERATOR_TOKEN>`. The
RP client pair is rejected with `401 unauthorized` — keep `OPERATOR_TOKEN` on
the server side; it must never reach a browser or mobile client.

```bash
# Credential inventory — safe metadata only (ids, labels, transports, backup
# flags, epoch-ms timestamps); public keys, counters, and handles never leave.
curl -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB/credentials
# → { "sub": "…", "credentials": [
#      { "credentialId", "deviceName", "transports", "aaguid",
#        "backupEligible", "backupState", "createdAt", "lastUsedAt" } ] }

# Revoke one passkey
curl -X DELETE -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB/credentials/$CREDENTIAL_ID
# → 200 { "ok": true, "remainingCredentials": 1 }
# → 404 not_found (unknown sub, or credentialId not on that sub)
# → 409 last_credential

# Erase the account — GDPR Art. 17
curl -X DELETE -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB
# → 200 { "ok": true } — user row, passkeys, the password credential,
#   recovery codes, email verification rows, and RBAC assignments are
#   removed (ON DELETE CASCADE); auth_requests keep no user link.
```

The `:sub` path parameter is the pairwise subject. A `credentialId` is only
revocable when it belongs to that `sub` — a cross-account id returns `404`, so
the value can safely travel through an RP route parameter.

### Self-service account endpoints

End users manage their own account through `/v1/inline/account/*`, all
authenticated by `Authorization: Bearer <id_token>` — the ES256 id_token the RP
backend obtained at `POST /v1/token` and hands back to the browser (or holds
server-side and proxies). The token is verified against
`/.well-known/jwks.json` (`iss` = `API_ORIGIN`, `aud` = `CLIENT_ID`, unexpired)
and its `sub` must resolve to an **active** user; anything else is `401
unauthorized`. These endpoints never accept `OPERATOR_TOKEN` or RP client
credentials, and CORS follows the same `ALLOWED_ORIGINS` allowlist as the rest
of `/v1/inline/*` (preflights advertise `GET, POST, DELETE, OPTIONS`).

```bash
# Credential inventory — same safe metadata as the operator list, plus
# username/email/hasPassword for the token's own subject.
curl -H "authorization: Bearer $ID_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials
# → 200 { "sub": "…", "username": null, "email": null, "emailVerified": false,
#         "hasPassword": false, "credentials": [
#           { "credentialId", "deviceName", "transports", "aaguid",
#             "backupEligible", "backupState", "createdAt", "lastUsedAt" } ] }

# Revoke one of the user's own passkeys
curl -X DELETE -H "authorization: Bearer $ID_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials/$CREDENTIAL_ID
# → 200 { "ok": true, "remainingCredentials": 1 }
# → 403 reauth_required | 404 not_found | 409 last_credential

# Rotate the recovery-code set — ten fresh pkr-… codes, shown once
curl -X POST -H "authorization: Bearer $ID_TOKEN" \
  http://localhost:3000/v1/inline/account/recovery-codes/rotate
# → 200 { "recoveryCodes": ["pkr-…", "… (10 total)"] }
# → 403 reauth_required

# Erase the account — GDPR Art. 17 self-service
curl -X DELETE -H "authorization: Bearer $ID_TOKEN" \
  http://localhost:3000/v1/inline/account
# → 200 { "ok": true, "erased": true } — user row, passkeys, the password
#   credential, recovery codes, email verification rows, and RBAC assignments
#   are removed (ON DELETE CASCADE); auth_requests.user_id and
#   registration_invites.consumed_by_user_id are set to NULL so ceremony
#   history keeps no user link. audit_events rows are intentionally kept —
#   see "Data retention" below — so /v1/audit pollers can observe the
#   user.erased event after the account is gone.
```

The three mutating endpoints require a **fresh** `auth_time` claim: the
id_token must have been issued from a sign-in no more than 900 seconds ago.
Stale tokens get `403 { "error": { "code": "reauth_required" } }` — run
`signInInline` again, exchange the code, and retry. Because id_tokens live
only 120 seconds, any unexpired token normally satisfies the window; the check
exists so a held-over or long-lived token can never alone authorize
destruction. `GET /v1/inline/account/credentials` is read-only and needs only
a valid token.

Revocation is scoped to the token's own `sub` — a `credentialId` belonging to
another user returns `404 not_found`. The last-credential guard is identical
to the operator rule: deleting the final passkey requires another remaining
sign-in method — a password credential, or a verified email when
`EMAIL_AUTH_ENABLED=true` — else `409 last_credential`. Recovery-code rotation
consumes every active code and mints a fresh set of ten in one transaction
(audit `recovery_codes.rotated`, actor `user:<sub>`); the new codes are
returned exactly once. Self-erasure commits the user delete and a `user.erased`
audit event (actor `user:<sub>`) in one transaction and, when
`EVENT_WEBHOOK_URL`/`EVENT_WEBHOOK_SECRET` are configured, pushes a signed
`user.erased` security event to the webhook after commit; the bearer token
cannot be reused afterwards because the user it resolved to is gone.

### SDK

```ts
import {
  getAccountCredentials,
  revokeAccountCredential,
  rotateRecoveryCodes,
  deleteAccount,
} from "http://localhost:3000/v1/elements.js";

const account = await getAccountCredentials({ apiUrl: API, idToken });
await revokeAccountCredential({ apiUrl: API, idToken, credentialId });
const { recoveryCodes } = await rotateRecoveryCodes({ apiUrl: API, idToken });
await deleteAccount({ apiUrl: API, idToken }); // irreversible
```

All four methods take `{ apiUrl, idToken }` and throw `KomisarError` carrying
the server's error `code` (`unauthorized`, `reauth_required`,
`last_credential`, `not_found`).

### What end users can self-serve

- **Add a passkey** — passkey-gated two-phase ceremony, or a bearer id_token
  shortcut (section 1).
- **Set/change a password** — bearer id_token (section 2).
- **Verify/link an email** — bearer id_token (section 3).
- **List and revoke own passkeys** — `GET`/`DELETE
  /v1/inline/account/credentials[/:credentialId]` (above).
- **Rotate own recovery codes** — `POST /v1/inline/account/recovery-codes/rotate`.
- **Erase own account** — `DELETE /v1/inline/account`.

The operator surface (`GET`/`DELETE /v1/users/:sub/credentials`, `DELETE
/v1/users/:sub`) remains for server-to-server administration: RP backends that
prefer keeping every destructive call behind their own session checks can
still proxy it exactly as below.

### Recommended RP-backend pattern for self-service passkey management

The RP backend already holds a verified session for the user and can hold
`OPERATOR_TOKEN` as a server-side secret — in this single-tenant deployment the
RP operator *is* the deployment operator. The simplest path is forwarding the
user's fresh id_token to `/v1/inline/account/*` above; alternatively, build
thin, session-bound routes that call the operator surface on the user's
behalf:

1. **Source `sub` from the session, never from the client.** The `sub` was
   fixed at the `/v1/token` exchange; accept at most the `credentialId` path
   parameter from the client.
2. **Step up before destructive calls.** Require a fresh id_token for revoke
   and erase operations — e.g. run `signInInline` again and exchange the code,
   then verify `sub` matches the session and `auth_time`/`iat` is seconds old.
   (The `/v1/inline/account/*` endpoints enforce the 900-second `auth_time`
   window server-side; for operator calls the freshness check is the RP's
   responsibility.)
3. **Map `409 last_credential` to UX.** When the passkey being revoked is the
   account's last sign-in method, the API refuses. Offer the user two paths:
   add another credential first (a new passkey, a password via
   `/v1/inline/password/set`, or — with `EMAIL_AUTH_ENABLED=true` — a verified
   email for OTP sign-in), or delete the account entirely via `DELETE
   /v1/users/:sub` — removal of all sign-in methods is an erasure decision.
4. **Confirm erasure explicitly.** `DELETE /v1/users/:sub` is irreversible;
   require the fresh-id_token step-up plus an explicit user confirmation, and
   clear the RP's own session/data afterwards.

```ts
// RP backend sketch — session.auth holds claims verified at /v1/token exchange.
app.get("/account/passkeys", requireSession, async (req, res) => {
  const r = await fetch(
    `${API}/v1/users/${req.session.sub}/credentials`,
    { headers: { authorization: `Bearer ${process.env.OPERATOR_TOKEN}` } },
  );
  res.status(r.status).json(await r.json());
});

app.delete("/account/passkeys/:credentialId", requireSession, async (req, res) => {
  // Step-up: the client completed a fresh signInInline and sent the new
  // authorization code; exchange it at POST /v1/token and require the same subject.
  const { id_token } = await exchangeCode(req.body.code, req.body.codeVerifier);
  const { payload } = await jwtVerify(id_token, JWKS, {
    issuer: API, audience: CLIENT_ID, algorithms: ["ES256"],
  });
  if (payload.sub !== req.session.sub) return res.status(403).json({ error: "subject mismatch" });

  const r = await fetch(
    `${API}/v1/users/${req.session.sub}/credentials/${req.params.credentialId}`,
    { method: "DELETE", headers: { authorization: `Bearer ${process.env.OPERATOR_TOKEN}` } },
  );
  if (r.status === 409) {
    // last_credential — surface "add a passkey/password first, or delete your account"
  }
  res.status(r.status).json(await r.json());
});
```

### The last-credential guard

Both `DELETE /v1/users/:sub/credentials/:credentialId` (operator) and `DELETE
/v1/inline/account/credentials/:credentialId` (self-service) refuse to remove
the account's final sign-in method: when the target is the **last passkey**,
the delete is allowed only if another sign-in method remains — a password
credential (passwords are a sign-in method but are not listed under
`credentials`), or, when `EMAIL_AUTH_ENABLED=true`, a **verified** email
address that can still receive passwordless sign-in OTP codes. An unverified
email, or any email when `EMAIL_AUTH_ENABLED=false`, does not count.
Otherwise the response is `409 last_credential` and the correct next step is
either enrolling a replacement credential first or full erasure via `DELETE
/v1/users/:sub` / `DELETE /v1/inline/account`. Concurrent revocations are
serialized — PostgreSQL locks the user row, SQLite serializes the transaction —
so two simultaneous deletes cannot both pass the guard.
`remainingCredentials` in the success response counts remaining passkeys.

## Reference

### Rate limits (per-route, in addition to the global `/v1/*` limiter)

| Endpoint | Limit | Window |
| --- | --- | --- |
| `/v1/inline/recover/options` | 10 per IP | 600 s |
| `/v1/inline/password/reset/start` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/password/reset/confirm` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/email/verify/start` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/email/verify/confirm` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/email/login/start` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/email/login/confirm` | 10 per IP | 600 s |
| `/v1/inline/password/login` | 10 per IP + 5 per identifier | 300 s |
| `/v1/inline/register/options` | 15 per IP | 600 s |

### Lifetimes

| Item | Lifetime |
| --- | --- |
| Inline ceremony (`requestId`/`bindToken`) | 5 minutes |
| Authorization `code` | 5 minutes |
| `id_token` | 120 seconds |
| Email challenges (`evt_…`, `prt_…`, `eml_…`) | `EMAIL_VERIFICATION_TTL_SECONDS` (default 900 s) |
| Recovery codes | until consumed or rotated by the next enrollment/recovery |
| PoW challenge | `POW_CHALLENGE_TTL_SECONDS` (default 300 s), single-use |

### Data retention (janitor sweeps)

`pruneExpired` runs at boot and on a 60-second timer — a single-winner sweep
under a PostgreSQL advisory lock on multi-pod deployments — and applies these
retentions:

| Rows | Purged when |
| --- | --- |
| `authorization_codes` | consumed >24 h ago, or expired >24 h ago while unconsumed |
| `pow_challenges` | consumed >24 h ago, or expired >24 h ago while unconsumed |
| orphan `users` (no passkey, no password credential) | `created_at` >24 h ago |
| `email_verifications` | consumed >7 d ago, or expired >7 d ago while unconsumed |
| `registration_invites` | consumed >7 d ago, or expired >7 d ago while unconsumed |
| `assertions` | `issued_at` >30 d ago |
| `auth_requests` | `created_at` >30 d ago (pending rows past `expires_at` are first marked `expired`; expired rows are purged 24 h after expiry) |
| `audit_events` | `created_at` >90 d ago |
| `ratelimit_counters` (PostgreSQL only) | `expires_at` reached |

**Erasure vs. audit retention.** Accounts are minimal-PII by default — a
passkey-only account is zero-profile-PII: no email, username, or other
identifying profile data is required. `DELETE /v1/users/:sub` and `DELETE
/v1/inline/account` delete the user row and cascade to credentials, recovery
codes, email verifications, `user_roles`, and `user_groups`;
`auth_requests.user_id` and `registration_invites.consumed_by_user_id` become
`NULL`. `audit_events` has no user foreign key and its rows — pairwise
`actor`/`target` subjects, `action`, client IP address (`ip`), User-Agent
(`ua`), `created_at` — are deliberately **not** deleted on erasure: they are
retained for 90 days for security auditing and compliance, so the compliance
trail and `/v1/audit` pollers can observe `user.erased` after the account is
gone. Audit rows age out after 90 days via the sweep above.

### Audit actions

Operator visibility via `GET /v1/audit` (`action` filter):

| Action | Emitted when |
| --- | --- |
| `credential.enrolled` | passkey registered |
| `credential.add_authorized` | add-credential assert phase passed |
| `credential.added` | add-credential create phase enrolled the passkey |
| `account.recovered` | recovery verify completed |
| `credentials.purged_on_recovery` | pre-existing credentials revoked during recovery |
| `credential.revoked` | operator or owning user deleted a credential |
| `recovery_codes.rotated` | user rotated their recovery-code set via `/v1/inline/account/recovery-codes/rotate` |
| `user.erased` | operator or owning user erased the account |
| `password.registered` / `password.login` / `password.set` | password account lifecycle |
| `password.reset_started` / `password.reset` | password reset start/confirm |
| `email.verification_started` / `email.verified` | email verification dispatched/confirmed |
| `email.login_started` / `email.login` | email OTP dispatched/confirmed |
| `token.exchanged` | authorization code exchanged |

## Related documents

- [docs/architecture-and-sessions.md](architecture-and-sessions.md) — the
  Komisar ↔ application ownership boundary: credential changes bound future
  authentication, but invalidating sessions your backend already issued is
  your responsibility (step-up, re-check, and audit-polling patterns).
- [examples/backends/README.md](../examples/backends/README.md) — reference
  backend integrations for the `/v1/token` exchange.
- [openapi/openapi.yaml](../openapi/openapi.yaml) — the authoritative API
  contract for every endpoint referenced above.
- [README.md](../README.md) — protocol positioning, endpoints, and
  configuration.
