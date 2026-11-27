# Architecture and application sessions

This document describes the ownership boundary between Komisar and your
application backend — what Komisar authenticates, what it hands back, and what
it deliberately does *not* manage — and the session-invalidation patterns that
follow from that boundary.

## Protocol positioning

Komisar implements **its own inline authorization-code + PKCE (S256)
protocol**. It is deliberately *not* a general-purpose OpenID Connect
Provider:

- There is **no hosted `/authorize` endpoint** and no redirect-based ceremony.
  Every credential check — WebAuthn passkey assertion, password verification,
  or verified-email OTP — runs inline on your relying-party origin through the
  `/v1/inline/*` JSON endpoints (via the `<komisar-login>` element or the
  headless SDK exports).
- There is **no broker or OP session cookie**. Komisar never sees, sets, or
  owns a browser session for your application.
- There is **one relying-party client per deployment**
  (`CLIENT_ID`/`CLIENT_SECRET`) — no dynamic client registration, no
  third-party client model, no per-client redirect registry.

What Komisar *does* emit is OIDC-*compatible* output: a signed **ES256
`id_token`** carrying `iss`, `aud`, pairwise `sub`, `iat`, `exp`, `auth_time`,
`jti`, `nonce`, `acr`, `amr`, and optional profile/RBAC claims, verifiable
against the public JWKS at `/.well-known/jwks.json` with standard JWT
libraries (`jose`, `jsonwebtoken`, framework JWT middleware, etc.).
`/.well-known/openid-configuration` (and the OAuth-shaped
`/.well-known/oauth-authorization-server` alias) exist for **metadata and key
discovery compatibility**: they advertise the issuer, `token_endpoint`,
`jwks_uri`, and the `inline_*` ceremony extension endpoints — and
intentionally omit `authorization_endpoint`.

Consequence: **drop-in redirect-based OIDC relying-party clients do not
work.** Any integration that expects to redirect the browser to an
`authorization_endpoint` has nothing to redirect to. Integrate the inline
element/SDK on the frontend and `POST /v1/token` on the backend instead.

## The five-step ownership boundary

The boundary is explicit and short. Komisar owns steps 1–3; your backend owns
steps 4–5.

1. **Komisar authenticates.** The browser runs an inline ceremony on your
   origin (`/v1/inline/auth`, `/register`, `/recover`, `/credentials/add`,
   `/password/*`, `/email/*`). Komisar verifies the authenticator, binds the
   PKCE `code_challenge`/`redirect_uri`/`state`/`nonce` to a pending
   `auth_request`, and marks it approved.
2. **Komisar returns a one-time authorization code.** A single-use code with a
   five-minute lifetime is minted and returned to the browser (the SDK hands
   your frontend `{ code, codeVerifier, state, nonce, redirect }`). Komisar
   stores only the code's SHA-256 hash.
3. **Your backend exchanges the code.** `POST /v1/token` with
   `grant_type=authorization_code`, the code, `redirect_uri`, the PKCE
   `code_verifier`, and your `CLIENT_ID`/`CLIENT_SECRET` (body or HTTP Basic).
   Komisar atomically consumes the code — it cannot be replayed — checks that
   the user is still `active`, records a unique `jti` in the `assertions`
   table, audits `token.exchanged`, and returns a **120-second ES256
   `id_token`**.
4. **Your backend verifies the token.** Locally, with no callback to Komisar:
   ES256 signature against `/.well-known/jwks.json`, `iss` = `API_ORIGIN`,
   `aud` = `CLIENT_ID`, unexpired `exp`, and your echoed `nonce`.
5. **Your backend establishes its own application session.** An httpOnly
   cookie mapped to a server-side session store, your own session JWT, a row
   in your database — whatever your application already uses. The demo
   relying party (`apps/demo`) does exactly this: verified claims are stored
   in a server-side map keyed by a random cookie.

**Komisar intentionally holds no application sessions.** After step 3 the
`id_token` is evidence of an authentication event, not a session token:
Komisar never validates it again and does not track which sessions your
backend derived from it. (Two narrow exceptions accept it as a bearer token
for *enrollment* authorization — `/v1/inline/credentials/add/options` and
`/v1/inline/password/set` — never as a session check.)

### What Komisar stores vs. what you own

| Komisar holds | Your application holds |
| --- | --- |
| users (pairwise sub, username, verified email, `status`) | session records keyed to `sub` |
| WebAuthn credentials, password hashes, recovery codes | session cookies / tokens it issued |
| pending `auth_requests`, one-time `authorization_codes` | its own authorization/cache state |
| issued `jti`s (assertions), JWKS keys, audit events | invalidation lists, `auth_time` policy |

## Why revocation in Komisar does not invalidate existing sessions

Because Komisar holds no application sessions, there is nothing on the
Komisar side to revoke. `DELETE /v1/users/:sub` (GDPR erasure) and
`DELETE /v1/users/:sub/credentials/:credentialId` (passkey revocation) remove
the *ability to authenticate in the future* — every sign-in path and the code
exchange require an `active` user — but they cannot reach into your backend's
session store. A session your backend established at step 5 remains valid
until **your** expiry or eviction removes it, even if the underlying Komisar
account no longer exists.

This is the same session-invalidation gap every assertion-based protocol has
(SAML, OIDC code flow): the assertion is a point-in-time proof, and the
session derived from it outlives the authority that minted it. The difference
is only that Komisar is explicit about owning nothing past step 3.

Closing that gap is the application's responsibility. The recommended
patterns below are complementary; combine them to taste.

## Recommended patterns

### 1. Short-lived application sessions + sliding revalidation

Treat the `id_token` claims as a snapshot taken at `auth_time`, not a durable
grant. Keep application session lifetimes short (minutes to low hours), and
re-validate the *server-side* session record — not just the cookie signature —
on each request or on a sliding interval. When revalidation fails (subject
gone, claims stale), destroy the session locally.

Role/group claims deserve special care: `roles` and `groups` are minted into
the token at exchange time and go stale the moment an operator changes
assignments. Prefer re-reading effective roles (`GET /v1/users/{sub}/roles`,
`GET /v1/users/{sub}/groups`) on a schedule or before privileged operations
rather than trusting session-cached copies indefinitely.

### 2. Periodic server-side re-check of the subject

Poll the operator surface — **`Authorization: Bearer $OPERATOR_TOKEN` only,
server-to-server; never expose `OPERATOR_TOKEN` to browsers** — for the
subjects with live sessions:

- `GET /v1/users/resolve?identifier=<sub>` → `404 not_found` once the user is
  erased. Cheap existence check.
- `GET /v1/users/{sub}/credentials` → `404` for an erased user, otherwise the
  current passkey inventory; compare credential ids/count against what the
  session recorded to detect revocations and new-device enrollments.
- `GET /v1/users?status=<status>` / the full `GET /v1/users` inventory →
  per-user `status` descriptor for lifecycle checks (see
  [disabled vs. erased](#disabled-vs-erased-users) below).
- `GET /v1/users/{sub}/roles`, `GET /v1/users/{sub}/groups` → authorization
  drift against session-cached claims.

A typical loop re-checks each live session's `sub` every N minutes and evicts
on `404`, non-`active` status, or credential/role divergence that your policy
considers invalidating.

### 3. Claims-aware sensitive actions

Mine the assertion before trusting it for high-value operations:

- **`auth_time` freshness** — require `auth_time` within your step-up window
  (e.g. 5–15 min for payments, credential changes, PII export). If the
  session's assertion is older, run a fresh inline sign-in to mint a new
  token. There is no `max_age` parameter; a new ceremony is the refresh.
- **`acr`/`amr` strength** — passkey ceremonies carry the passkey ACR
  (`amr` = `["pop","uv"]`), password issues `acr=urn:komisar:acr:password` /
  `amr=["pwd"]`, email OTP `acr=urn:komisar:acr:email` / `amr=["otp"]`.
  Require the passkey ACR for the strongest binding.
- **`jti` replay awareness** — every token gets a unique `uuidv7` `jti`
  recorded server-side. Keeping a short-lived `jti` set on your side lets you
  reject a replayed token used to bootstrap additional sessions.
- **`rid`** — the `auth_request` id behind the assertion, useful for
  correlating a session back to its originating ceremony in the audit log.
- **`ctx_hash` / `act`** — when you bind a transaction payload at ceremony
  init (`action_context`) or mint a delegated token (`actor`), verify these
  on the sensitive action itself rather than trusting a session note.

### 4. Audit-driven eviction

`GET /v1/audit` is the proactive channel: poll it with `action` filters and
evict local sessions for affected subjects before your periodic re-check
would notice. Events are keyset-paginated `(created_at, id)` newest-first;
`from`/`to` are inclusive epoch-millisecond bounds. Overlap the window
slightly and dedupe by event `id` (or keep the `nextCursor` between polls).

Session-relevant actions emitted today:

| `action` | `actor` | `target` | Suggested reaction |
| --- | --- | --- | --- |
| `user.erased` | `operator` | `<sub>` | Evict **all** sessions for the sub. |
| `credential.revoked` | `operator` | `<sub>` | Evict or require step-up; a device was removed. |
| `account.recovered` | `user:<sub>` | `<sub>` | Recovery minted a replacement credential — with default destructive recovery all prior credentials were revoked; evict other sessions for the sub. |
| `credentials.purged_on_recovery` | `count:<n>` | `<sub>` | Companion event confirming `n` credentials were wiped. |
| `credential.enrolled` / `credential.added` | `user:<sub>` | `<sub>` | New passkey enrolled; refresh the credential inventory you cache. |
| `password.reset` | `user:<sub>` | `<sub>` | Classic "sign out everywhere" signal — evict other sessions. |
| `password.set` | `user:<sub>` | `<sub>` | Password added/changed; policy-dependent. |
| `user.role.assigned` / `user.role.revoked` | `operator` | `user:<sub> role:<name>` | RBAC drift — refresh cached roles or evict privileged sessions. |
| `user.group.assigned` / `user.group.revoked` | `operator` | `user:<sub> group:<name>` | Same, via group membership. |
| `group.role.assigned` / `group.role.revoked` | `operator` | `group:<g> role:<r>` | Indirect drift — cannot be mapped to subs without a group→members lookup; refresh affected sessions or rely on short claim TTLs. |
| `token.exchanged` | `rp:<client_id>` | `<sub>` | A fresh sign-in exists; usable for "newest session wins" policies. |

Note the two `target` shapes: account-level events carry the bare pairwise
`sub`; RBAC events carry `user:<sub> role:<name>` / `user:<sub> group:<name>`
— filter by `action` and parse the `user:<sub>` prefix rather than matching
`target` exactly.

### 5. Disabled vs. erased users

Komisar's offboarding primitive is **`DELETE /v1/users/:sub`** — it erases the
user row, credentials, recovery codes, and pending verification state, emits
`user.erased`, and returns `404` thereafter from `resolve`, `credentials`,
`roles`, and `groups` lookups for that sub. In your application, treat a `404`
re-check or a `user.erased` audit event as a hard eviction: destroy the
session and delete or anonymize local account state according to your own
retention policy. Do not keep serving a "profile" for a sub Komisar reports
as gone.

The `users.status` lifecycle column (`active` by default) gates every sign-in
and the code exchange: non-`active` users fail with the same generic
`invalid_credentials` / `forbidden` / `invalid_grant` errors as unknown
users, so a disabled account can mint **no new sessions** — but, exactly like
erasure, it does nothing to sessions already established. Status is surfaced
on the `GET /v1/users` inventory descriptors (there is no per-sub status
endpoint; `resolve` intentionally omits it), so an application that needs to
honor disabled accounts should either page `GET /v1/users?status=active` and
diff against its session subjects, or treat any non-`active`/`404` re-check
result as an eviction signal. The practical rule is the same in both cases:
**Komisar state changes bound future authentication; your re-check/audit
pipeline bounds existing sessions.**

## Putting it together

A defensible default for a new integration:

1. httpOnly session cookie → server-side record `{ sub, claims, auth_time,
   issued_jti, expires_at }`, lifetime in the minutes–hours range.
2. Sliding revalidation of that record per request; hard eviction on expiry.
3. A poller hitting `GET /v1/audit` every 30–120 s for `user.erased`,
   `credential.revoked`, `account.recovered`, `password.reset`, and the
   `user.role.revoked`/`user.group.revoked` actions; evict matching subs.
4. A slower reconciler re-resolving each live sub (`/v1/users/resolve` +
   `/v1/users/{sub}/credentials` + RBAC endpoints) on a 5–15 min cadence for
   anything the audit filters missed.
5. `auth_time` + `acr` checks inlined at sensitive endpoints instead of a
   blanket session trust.

## Related documents

- [docs/account-management.md](account-management.md) — account lifecycle:
  registration modes, credential enrollment, recovery, and erasure.
- [examples/backends/README.md](../examples/backends/README.md) — reference
  backend integration implementing this boundary.
- [openapi/openapi.yaml](../openapi/openapi.yaml) — the authoritative API
  contract for every endpoint referenced above.
- [README.md](../README.md) — protocol positioning, endpoints, and
  configuration.
