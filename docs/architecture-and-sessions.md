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

The account itself is minimal-PII by default: a passkey-only account is
zero-profile-PII — no email, username, or other identifying data is required
(username and email exist only when `PASSWORD_AUTH_ENABLED` /
`EMAIL_AUTH_ENABLED` flows are used). The durable exception is `audit_events`,
which retains the client IP address, User-Agent, pairwise `sub`, actor, and
action for 90 days — including after account erasure — for security auditing
and compliance.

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
  [disabled vs. erased](#5-disabled-vs-erased-users) below).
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

Komisar's offboarding primitive is **`DELETE /v1/users/:sub`** (operator) —
`DELETE /v1/inline/account` runs the same erasure for the signed-in user with
`Authorization: Bearer <id_token>` and a fresh `auth_time`. In one transaction
the user row is deleted and the schema cascades to `webauthn_credentials`,
`password_credentials`, `recovery_codes`, `email_verifications`, `user_roles`,
and `user_groups`; `auth_requests.user_id` and
`registration_invites.consumed_by_user_id` are set to `NULL` so ceremony
history keeps no user link. A `user.erased` audit event is committed in the
same transaction (actor `operator` or `user:<sub>`) and, when
`EVENT_WEBHOOK_URL`/`EVENT_WEBHOOK_SECRET` are configured, a signed
`user.erased` security event is pushed to the webhook after commit.
`audit_events` rows themselves are **not** deleted — they carry the pairwise
`sub`, action, actor, client IP address, User-Agent, and timestamp, and
keeping them is what lets your `/v1/audit` poller observe the erasure after
the account is gone; they age out after 90 days (see
[data retention](#data-retention-and-the-janitor)).

Lookups for the erased sub return `404` thereafter from `resolve`,
`credentials`, `roles`, and `groups`. In your application, treat a `404`
re-check or a `user.erased` event — from either feed — as a hard eviction:
destroy the session and delete or anonymize local account state according to
your own retention policy. Do not keep serving a "profile" for a sub Komisar
reports as gone.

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

## Application session lifecycle

The checklist above is policy; this section is the concrete machinery. Every
relying-party backend implements the same four phases around its own session
store — creation, expiration, logout, and revocation. Komisar is contacted
only twice: at exchange time (`POST /v1/token`) and by the server-to-server
revocation pollers. Everything else is local.

```mermaid
sequenceDiagram
    participant UA as Browser
    participant RP as Your backend
    participant SS as Session store
    participant K as Komisar

    Note over RP,SS: Phase 1 — session creation
    UA->>RP: POST /api/exchange { code, codeVerifier, nonce }
    RP->>K: POST /v1/token (code + code_verifier + client credentials)
    K-->>RP: 120 s ES256 id_token
    RP->>RP: verify signature, iss, aud, exp, nonce; reject replayed jti
    RP->>SS: insert record, indexed by sessionId and sub
    RP-->>UA: Set-Cookie: app_session=…; HttpOnly; Secure; SameSite=Lax

    Note over RP,SS: Phase 2 — expiration (per request + sweeper)
    UA->>RP: request with session cookie
    RP->>SS: load by sessionId
    alt expired (idle or absolute) or missing
        RP->>SS: delete record
        RP-->>UA: 401 + expired cookie
    else valid
        RP->>SS: lastSeenAt=now; expiresAt=now+idleTTL (capped)
        RP-->>UA: 200
    end

    Note over RP,SS: Phase 3 — logout
    UA->>RP: POST /api/logout · POST /api/logout-all
    RP->>SS: delete this sessionId · delete all records for sub
    RP-->>UA: 200 + expired cookie

    Note over RP,K: Phase 4 — revocation (server-to-server triggers)
    loop every 30–120 s
        RP->>K: GET /v1/audit (Authorization: Bearer OPERATOR_TOKEN)
        K-->>RP: user.erased / credential.revoked / account.recovered / password.reset
        RP->>SS: revokeSessionsForSub(target)
    end
    loop every 5–15 min
        RP->>K: GET /v1/users/resolve?identifier=<sub> (+ /v1/users/{sub}/credentials)
        K-->>RP: 200, or 404 once erased
        RP->>SS: revokeSessionsForSub(sub) on 404 / drift
    end
    Note over RP: local admin or user-initiated credential revocation /<br/>password change calls revokeSessionsForSub(sub) directly
```

### The session record and its two indexes

One record per live session, keyed primarily by the opaque `sessionId` carried
in the cookie and secondarily by `sub` so that sign-out-everywhere and
revocation can find every session a subject holds:

```typescript
interface SessionRecord {
  sessionId: string;         // >=256-bit opaque id — the cookie value itself
  sub: string;               // pairwise subject from the verified id_token
  authTime: number;          // id_token auth_time (epoch ms) — step-up checks
  issuedJti: string;         // id_token jti — correlates to Komisar assertions
  createdAt: number;         // epoch ms
  lastSeenAt: number;        // epoch ms of last authenticated request
  expiresAt: number;         // sliding idle deadline, touched per request
  absoluteExpiresAt: number; // hard deadline, fixed at creation
}

// Redis:  SET sess:<sessionId> <record>  +  SADD sess:by-sub:<sub> <sessionId>
// SQL:    sessions table, PRIMARY KEY (session_id), INDEX (sub)
interface SessionStore {
  put(record: SessionRecord): void;
  get(sessionId: string): SessionRecord | undefined;
  remove(sessionId: string): void;
  removeAllForSub(sub: string, exceptSessionId?: string): number;
  sweepExpired(now: number): number; // periodic cleanup
  liveSubs(): string[];              // feeds the re-check reconciler
}
```

A minimal in-memory implementation (what the demo RP and `examples/backends`
approximate; swap for Redis/SQL in production):

```typescript
class InMemorySessionStore implements SessionStore {
  private byId = new Map<string, SessionRecord>();
  private bySub = new Map<string, Set<string>>();

  put(record: SessionRecord): void {
    this.byId.set(record.sessionId, record);
    const ids = this.bySub.get(record.sub) ?? new Set<string>();
    ids.add(record.sessionId);
    this.bySub.set(record.sub, ids);
  }

  get(sessionId: string) {
    return this.byId.get(sessionId);
  }

  remove(sessionId: string): void {
    const record = this.byId.get(sessionId);
    if (!record) return;
    this.byId.delete(sessionId);
    const ids = this.bySub.get(record.sub);
    if (!ids) return;
    ids.delete(sessionId);
    if (ids.size === 0) this.bySub.delete(record.sub);
  }

  removeAllForSub(sub: string, exceptSessionId?: string): number {
    let removed = 0;
    for (const id of [...(this.bySub.get(sub) ?? [])]) {
      if (id === exceptSessionId) continue;
      this.remove(id);
      removed += 1;
    }
    return removed;
  }

  sweepExpired(now: number): number {
    let removed = 0;
    for (const r of [...this.byId.values()]) {
      if (now >= r.expiresAt || now >= r.absoluteExpiresAt) {
        this.remove(r.sessionId);
        removed += 1;
      }
    }
    return removed;
  }

  liveSubs(): string[] {
    return [...this.bySub.keys()];
  }
}
```

### Phase 1 — session creation (`POST /api/exchange`)

The browser completes an inline ceremony and POSTs
`{ code, codeVerifier, nonce }` to your callback handler. The handler runs
steps 3–5 of the [ownership boundary](#the-five-step-ownership-boundary) —
exchange, verify, establish session:

```typescript
import { randomBytes } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const IDLE_TTL_MS = 30 * 60 * 1000;          // sliding idle window
const ABSOLUTE_TTL_MS = 12 * 60 * 60 * 1000; // hard cap from creation
const SESSION_COOKIE = "app_session";
const JWKS = createRemoteJWKSet(new URL(`${API_URL}/.well-known/jwks.json`));
const sessions = new InMemorySessionStore();
const usedJti = new Map<string, number>();   // jti -> drop-after (epoch ms)

// POST /api/exchange — body: { code, codeVerifier, nonce }
async function handleExchange(req, res) {
  const { code, codeVerifier, nonce } = await readJson(req);

  // POST /v1/token — consumes the single-use code atomically.
  // 401 invalid_client on bad credentials; 400 invalid_grant on an
  // expired/consumed code, redirect_uri mismatch, or wrong code_verifier.
  const tokenRes = await fetch(`${API_URL}/v1/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      code,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier,
    }),
  });
  const body = await tokenRes.json();
  if (!tokenRes.ok || !body.id_token) {
    return sendJson(res, 401, { error: "token exchange failed" });
  }

  // ES256 signature (kid -> JWKS), iss === API_ORIGIN, aud === CLIENT_ID,
  // and exp — jwtVerify enforces all of them. The token lives 120 s.
  const { payload } = await jwtVerify(body.id_token, JWKS, {
    issuer: API_URL,
    audience: CLIENT_ID,
    algorithms: ["ES256"],
  });
  if (payload.nonce !== nonce) {
    return sendJson(res, 400, { error: "nonce mismatch" });
  }

  // jti replay check: each assertion may mint at most one session. The set
  // only needs to outlive the token (~10 min); Komisar records the same jti
  // in its assertions table.
  if (typeof payload.jti !== "string" || usedJti.has(payload.jti)) {
    return sendJson(res, 409, { error: "assertion already used" });
  }
  usedJti.set(payload.jti, Date.now() + 10 * 60_000);

  const now = Date.now();
  const record: SessionRecord = {
    sessionId: randomBytes(32).toString("base64url"), // 256-bit opaque id
    sub: payload.sub as string,
    authTime: Number(payload.auth_time) * 1000,       // JWT seconds -> ms
    issuedJti: payload.jti,
    createdAt: now,
    lastSeenAt: now,
    expiresAt: now + IDLE_TTL_MS,
    absoluteExpiresAt: now + ABSOLUTE_TTL_MS,
  };
  sessions.put(record);
  sendJson(res, 200, { ok: true }, {
    "set-cookie":
      `${SESSION_COOKIE}=${record.sessionId}; Path=/; HttpOnly; Secure; SameSite=Lax`,
  });
}
```

Notes on the cookie:

- **`HttpOnly`** — the session id must never be readable from JS; XSS then
  cannot exfiltrate it.
- **`Secure`** — omit it only for plain-HTTP localhost development (the Node
  example sets it conditionally on the request protocol).
- **`SameSite=Lax`** — the cookie rides top-level navigations but not cross-site
  subrequests; combined with a JSON-only API this is usually sufficient CSRF
  protection. If you accept cross-origin POSTs, add an explicit CSRF token.
- The cookie value *is* the session id — a ≥256-bit CSPRNG string, not a JWT
  and not the `id_token`. There is nothing to verify client-side; the store
  lookup *is* the check.

### Phase 2 — expiration: sliding idle TTL under an absolute cap

Two deadlines live on every record. `expiresAt` slides forward on each
authenticated request (idle eviction); `absoluteExpiresAt` never moves (hard
cap — sliding must not extend past it). A request fails either check → the
record is deleted, the cookie is expired, and the response is `401`:

```typescript
// Per-request gate in front of protected handlers.
function loadSession(req, res): SessionRecord | null {
  const sid = cookies(req)[SESSION_COOKIE];
  const record = sid ? sessions.get(sid) : undefined;
  if (!record) return null; // unknown / already revoked / evicted

  const now = Date.now();
  if (now >= record.expiresAt || now >= record.absoluteExpiresAt) {
    sessions.remove(record.sessionId);
    res.setHeader(
      "set-cookie",
      `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0`,
    );
    return null; // caller responds 401
  }

  record.lastSeenAt = now;
  // Slide the idle deadline, but never beyond the absolute cap.
  record.expiresAt = Math.min(now + IDLE_TTL_MS, record.absoluteExpiresAt);
  sessions.put(record);
  return record;
}

// GET /api/me — the same shape as examples/backends:
function handleMe(req, res) {
  const session = loadSession(req, res);
  if (!session) return sendJson(res, 401, { error: "not signed in" });
  sendJson(res, 200, { sub: session.sub, authTime: session.authTime });
}

// Periodic cleanup so expired records cannot linger between requests
// (harmless for correctness; keeps the store and the sub index small):
setInterval(() => sessions.sweepExpired(Date.now()), 60_000).unref();
```

### Phase 3 — logout: this device, and sign-out-everywhere

Both flavors are pure session-store operations:

```typescript
// POST /api/logout — delete only the calling session.
function handleLogout(req, res) {
  const sid = cookies(req)[SESSION_COOKIE];
  if (sid) sessions.remove(sid);
  sendJson(res, 200, { ok: true }, {
    "set-cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0`,
  });
}

// POST /api/logout-all — delete every session indexed under this sub.
function handleLogoutAll(req, res) {
  const session = loadSession(req, res);
  if (!session) return sendJson(res, 401, { error: "not signed in" });
  sessions.removeAllForSub(session.sub);
  sendJson(res, 200, { ok: true }, {
    "set-cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0`,
  });
}
```

**There is no Komisar logout call to make.** Komisar holds no application
session and minted only a 120-second assertion that is already dead by the
time logout matters — there is no `/v1/logout` and nothing server-side to
invalidate. Deleting local records *is* the logout.

### Phase 4 — revocation: `revokeSessionsForSub` and its triggers

One function backs every eviction path. Keep it boring — the interesting part
is where it gets called from:

```typescript
function revokeSessionsForSub(
  sub: string,
  reason: string,
  exceptSessionId?: string,
): number {
  const removed = sessions.removeAllForSub(sub, exceptSessionId);
  if (removed > 0) {
    console.log(`revoked ${removed} session(s) for sub (${reason})`);
  }
  return removed;
}
```

**(a) Audit-driven eviction.** Poll `GET /v1/audit` with
`Authorization: Bearer $OPERATOR_TOKEN` — server-to-server only, never expose
the operator token to browsers. Events are `(created_at, id)` keyset-paginated
newest-first with inclusive epoch-millisecond `from`/`to` bounds; overlap the
window slightly and dedupe by event `id` (or keep `nextCursor` between polls):

```typescript
const REVOKING_ACTIONS = new Set([
  "user.erased",        // operator erased the account — evict everything
  "credential.revoked", // operator removed a passkey — evict or step-up
  "account.recovered",  // recovery rotated credentials — evict other sessions
  "password.reset",     // classic sign-out-everywhere signal
]);
const seenEvents = new Set<string>(); // bounded; ids are uuidv7, prune by size
let auditSince = Date.now();

async function pollAuditEvents(): Promise<void> {
  const url = new URL(`${API_URL}/v1/audit`);
  url.searchParams.set("from", String(auditSince - 5_000)); // 5 s overlap
  url.searchParams.set("limit", "500");
  const res = await fetch(url, {
    headers: { authorization: `Bearer ${OPERATOR_TOKEN}` },
  });
  if (!res.ok) return;
  auditSince = Date.now();
  const { events } = await res.json(); // {id, actor, action, target, createdAt}
  for (const event of events) {
    if (seenEvents.has(event.id)) continue; // dedupe the overlap window
    seenEvents.add(event.id);
    if (typeof event.target !== "string") continue;
    if (!REVOKING_ACTIONS.has(event.action)) continue;
    // Account-level events carry the bare pairwise sub; RBAC events carry
    // "user:<sub> role:<name>" — parse the prefix to cover both shapes.
    const sub = /^user:(\S+)/.exec(event.target)?.[1] ?? event.target;
    revokeSessionsForSub(sub, `audit:${event.action}`);
  }
}
setInterval(pollAuditEvents, 60_000).unref();
```

**(b) Periodic subject re-check.** The audit feed only carries what Komisar
recorded as an event; a slower reconciler re-resolves each live `sub` so that
anything missed — and hard states like erasure — still bound existing
sessions:

```typescript
async function recheckLiveSubs(): Promise<void> {
  const headers = { authorization: `Bearer ${OPERATOR_TOKEN}` };
  for (const sub of sessions.liveSubs()) {
    // Cheap existence check: 404 once the user is erased.
    const res = await fetch(
      `${API_URL}/v1/users/resolve?identifier=${encodeURIComponent(sub)}`,
      { headers },
    );
    if (res.status === 404) {
      revokeSessionsForSub(sub, "recheck:resolve-404");
      continue;
    }
    // Deeper drift check: compare the credential inventory against what the
    // session recorded; 404 means the sub is gone.
    const creds = await fetch(
      `${API_URL}/v1/users/${encodeURIComponent(sub)}/credentials`,
      { headers },
    );
    if (creds.status === 404) {
      revokeSessionsForSub(sub, "recheck:credentials-404");
      continue;
    }
    const { credentials } = await creds.json();
    // …diff credentials[].credentialId against your session-cached set and
    // evict on policy-violating drift.
  }
}
setInterval(recheckLiveSubs, 5 * 60_000).unref();
```

`resolve` intentionally omits lifecycle `status` — to honor disabled accounts,
page `GET /v1/users?status=active` and diff against `liveSubs()` as described
in [disabled vs. erased users](#5-disabled-vs-erased-users).

**(c) Local triggers.** When *your own application* initiates the credential
change — an admin console or a user-facing "remove this passkey" / "change
password" flow — revoke immediately rather than waiting for the next audit
poll:

```typescript
// Admin/user "remove this passkey": DELETE the credential in Komisar, then
// drop the subject's sessions in the same handler.
async function handleLocalCredentialRevoke(sub: string, credentialId: string) {
  const res = await fetch(
    `${API_URL}/v1/users/${encodeURIComponent(sub)}` +
      `/credentials/${encodeURIComponent(credentialId)}`,
    { method: "DELETE", headers: { authorization: `Bearer ${OPERATOR_TOKEN}` } },
  );
  if (res.ok || res.status === 404) {
    revokeSessionsForSub(sub, "local:credential-revoked");
  }
}

// A password change the *current* user just proved themselves through should
// evict every other session but keep this one:
//   revokeSessionsForSub(sub, "local:password-changed", current.sessionId);
```

Wire the same function into `DELETE /v1/users/{sub}` proxying (erasure must
evict everything immediately) and any local "deactivate account" path. With
all three triggers sharing `revokeSessionsForSub`, Komisar-side state changes
and local policy decisions converge on one code path — which is the whole
point of keeping the sub index.

## Signed security-event webhooks

The audit poller in phase 4 is pull-based. `EVENT_WEBHOOK_URL` +
`EVENT_WEBHOOK_SECRET` add the complementary **push** channel: when both are
set, Komisar POSTs a signed JSON event to the configured endpoint as session-
relevant security events occur. Setting the URL without the secret fails
startup validation; the secret must be at least 16 characters (24 in
production).

Each delivery is a `POST` with `content-type: application/json` and an
`X-Komisar-Signature` header. The body is a single event object:

```json
{
  "id": "018e9f3a-…",                  // uuidv7 event id — dedupe key
  "type": "credential.revoked",        // same action vocabulary as /v1/audit
  "occurredAt": "2026-11-27T12:00:00.000Z", // ISO-8601 timestamp
  "sub": "pairwise-sub",               // subject the event concerns
  "actor": "operator",                 // actor that triggered the event
  "data": { "credentialId": "cred-9" } // optional event-specific details
}
```

The `X-Komisar-Signature` header has the form `t=<unix_seconds>,v1=<hex>`
where `v1` is the HMAC-SHA256 (hex) of the string `"<t>.<raw_request_body>"`
keyed with `EVENT_WEBHOOK_SECRET`. Receivers must recompute the MAC over the
**raw** body — do not re-serialize a parsed JSON object, since key order and
whitespace change the bytes — compare in constant time, and enforce a
freshness window on `t` (e.g. ±5 minutes) to bound replays:

```typescript
import { createHmac, timingSafeEqual } from "node:crypto";

function verifyKomisarSignature(
  header: string | undefined,
  rawBody: string,
  secret: string,
  toleranceSeconds = 300,
): boolean {
  const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header ?? "");
  if (!match) return false;
  const [, t, v1] = match;
  if (Math.abs(Date.now() / 1000 - Number(t)) > toleranceSeconds) return false;
  const expected = createHmac("sha256", secret)
    .update(`${t}.${rawBody}`)
    .digest("hex");
  return timingSafeEqual(Buffer.from(v1, "hex"), Buffer.from(expected, "hex"));
}
```

Event `type` values use the same action vocabulary as the audit log — see the
session-relevant actions table under [audit-driven eviction](#4-audit-driven-eviction):
`user.erased`, `credential.revoked`, `credential.enrolled`,
`credential.added`, `account.recovered`, `credentials.purged_on_recovery`,
`password.reset`, `password.set`, `user.role.assigned`, `user.role.revoked`,
`user.group.assigned`, `user.group.revoked`, `group.role.assigned`,
`group.role.revoked`, and `token.exchanged`.

Delivery properties to design around:

- **At-most-once, fire-and-forget.** Each event is delivered at most once,
  asynchronously off the request path, with a 5-second timeout and no
  redirects (`redirect: "error"`). There are no retries in this foundation —
  a failed delivery is logged on the Komisar side and lost. Keep the audit
  poller as the durable channel and treat webhook events as latency wins, or
  reconcile gaps by falling back to `GET /v1/audit`.
- **Dedupe by `id`.** Combine webhook events with audit-poll events in the
  same eviction path; both feeds describe the same underlying occurrences.
- **Never log the secret.** `EVENT_WEBHOOK_SECRET` is a shared symmetric
  credential — rotate it like `OPERATOR_TOKEN`, and keep it out of receiver
  logs just as Komisar keeps it out of its own.

## Data retention and the janitor

Komisar self-cleans with `pruneExpired` — a sweep that runs at boot and on a
60-second timer. On PostgreSQL deployments the sweep takes a `pg_try_advisory_lock`
so only one pod prunes per pass, and it additionally reaps expired
`ratelimit_counters` rows. Retentions:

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

Two consequences for the session machinery above:

- **`/v1/audit` is a bounded window.** Events older than 90 days are gone, so
  audit-driven eviction must run continuously — a poller that restarts after
  days offline can only look back as far as the retained rows. The periodic
  subject re-check (trigger b) covers anything that fell out of the window.
- **Erasure leaves audit rows behind on purpose.** `DELETE` on a user cascades
  credentials, recovery codes, verification rows, and RBAC assignments but
  never touches `audit_events` (there is no user foreign key). Those rows
  retain the client IP address, User-Agent, pairwise `sub` (actor/target),
  and action for 90 days for security auditing and compliance — the retained
  `user.erased` row and the rest of that sub's history are the compliance
  trail; they disappear only via the 90-day sweep, not via the delete itself.

## Related documents

- [docs/account-management.md](account-management.md) — account lifecycle:
  registration modes, credential enrollment, recovery, and erasure.
- [examples/backends/README.md](../examples/backends/README.md) — reference
  backend integration implementing this boundary.
- [openapi/openapi.yaml](../openapi/openapi.yaml) — the authoritative API
  contract for every endpoint referenced above.
- [README.md](../README.md) — protocol positioning, endpoints, and
  configuration.
