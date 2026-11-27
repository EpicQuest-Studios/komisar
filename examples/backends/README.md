# Komisar backend integration examples

Standalone, copy-pasteable relying-party backends that complete the server side
of a Komisar sign-in: exchange the browser's one-time authorization code for an
ES256 `id_token`, verify it, and establish an application-local session.

Each directory is self-contained and intentionally **outside the pnpm
workspace** — copy the whole folder into your own project and install only the
dependencies listed there.

| Example | Stack | Token verification |
| ------- | ----- | ------------------ |
| [`node/`](node/) | Node.js + TypeScript, `fetch` | [`jose`](https://www.npmjs.com/package/jose) (`createRemoteJWKSet` + `jwtVerify`) |
| [`go/`](go/) | `net/http` | [`github.com/lestrrat-go/jwx/v2`](https://github.com/lestrrat-go/jwx) (`jwk.Cache` + `jwt.Parse`) |
| [`python/`](python/) | stdlib `http.server` + `httpx` | [`PyJWT[crypto]`](https://pyjwt.readthedocs.io) (`PyJWKClient`) |
| [`java/`](java/) | `java.net.http.HttpClient` | [`com.nimbusds:nimbus-jose-jwt`](https://connect2id.com/products/nimbus-jose-jwt) (`ConfigurableJWTProcessor` + `RemoteJWKSet`) |

## The five-step flow

1. **Inline ceremony in the browser.** `<komisar-login>` (or the headless
   `signInInline`/`registerInline`/`recoverInline`/`addCredentialInline`
   helpers from `/v1/elements.js`) runs WebAuthn on *your* origin and produces
   `{ code, codeVerifier, state, nonce, redirect }`. The `codeVerifier` never
   leaves the browser except in the next step — it is the PKCE S256 secret.
2. **Browser hands the code to your backend.** Your callback sends
   `{ code, codeVerifier, nonce }` to a server-side endpoint you control
   (`POST /api/exchange` in these examples). `CLIENT_SECRET` is never present
   in the browser.
3. **Backend exchanges the code.** `POST {KOMISAR_API_URL}/v1/token` with
   `grant_type=authorization_code`, `code`, `client_id`, `client_secret`,
   `redirect_uri`, and `code_verifier` — as JSON or
   `application/x-www-form-urlencoded`, with the secret in the body or as HTTP
   Basic auth. The code is single-use and consumed atomically; success returns
   `{ id_token, assertion, token_type: "Bearer", expires_in: 120 }`
   (`assertion` is a compatibility alias of `id_token`). Failures are
   `401 invalid_client` (bad credentials) or `400 invalid_grant` (expired or
   consumed code, `redirect_uri` mismatch, wrong `code_verifier`).
4. **Backend verifies the ES256 `id_token`.** Fetch keys from
   `{KOMISAR_API_URL}/.well-known/jwks.json` and validate:
   - signature (`alg=ES256`, `kid` resolved from the JWKS),
   - `iss` exactly equal to `KOMISAR_API_URL` (the service's `API_ORIGIN`),
   - `aud` exactly equal to `CLIENT_ID`,
   - `exp`/`iat` — the token lives for 120 seconds; treat it as a proof of
     authentication, not a session token,
   - `nonce` equal to the nonce the browser generated for this ceremony.
   The verified claims include `sub` (pairwise, stable per service+client,
   unlinkable elsewhere), `jti`, `rid` (auth request id), `auth_time`, `acr`
   (`urn:komisar:acr:passkey`, `urn:komisar:acr:password`, or
   `urn:komisar:acr:email`), `amr` (`["pop","uv"]`, `["pwd"]`, or `["otp"]`),
   plus optional `preferred_username`, `email`/`email_verified`, `roles`,
   `groups` (non-empty only — empty arrays are omitted), `ctx_hash`, and
   `act.sub`.
5. **Backend establishes an application-local session.** Mint your own
   session — an `HttpOnly`/`SameSite` cookie, a database row, whatever your
   app already uses — keyed by the verified `sub`. The examples use a signed-in
   cookie plus an in-memory claims map; use your real session store in
   production.

## From example to production: the session lifecycle

The examples intentionally keep sessions minimal — an in-memory map with no
expiry. Production backends need the full four-phase lifecycle described in
[docs/architecture-and-sessions.md — Application session
lifecycle](../../docs/architecture-and-sessions.md#application-session-lifecycle):
creation, expiration, logout, and revocation. The example endpoints map onto
it directly:

| Example endpoint | Production counterpart |
| ---------------- | ---------------------- |
| `POST /api/exchange` | Phase 1 — after `POST /v1/token` + ES256 `id_token` verification (`iss`, `aud`, `exp`, `nonce`, `jti` replay check), store a session record `{ sessionId, sub, authTime, issuedJti, createdAt, lastSeenAt, expiresAt, absoluteExpiresAt }` indexed by both `sessionId` and `sub`, and set an `HttpOnly`/`Secure`/`SameSite=Lax` cookie carrying a ≥256-bit opaque `sessionId`. |
| `GET /api/me` | Phase 2 — the per-request lookup: reject when past the sliding idle TTL (`expiresAt`) or the absolute TTL (`absoluteExpiresAt`), delete the expired record, expire the cookie, and return `401`; otherwise slide `expiresAt` forward. A periodic sweeper removes expired records between requests. |
| `POST /api/logout` | Phase 3 — delete only the current `sessionId` and expire the cookie. A `POST /api/logout-all` variant deletes *every* record indexed under the session's `sub` (sign-out everywhere). No Komisar call is needed — Komisar holds no application session. |
| — | Phase 4 — `revokeSessionsForSub(sub)` driven by a `GET /v1/audit` poller (`Authorization: Bearer $OPERATOR_TOKEN`; `user.erased`, `credential.revoked`, `account.recovered`, `password.reset`), periodic `GET /v1/users/resolve?identifier=<sub>` / `GET /v1/users/{sub}/credentials` re-checks of live subs, and local admin/user-initiated credential revocation or password changes. |

The `sub` index is what makes the last row possible: every eviction path —
operator action seen in the audit feed, a `404` re-check, or a local policy
decision — converges on deleting all sessions for one pairwise subject.

## Do not use redirect-based OIDC auto-discovery libraries

Komisar deliberately **omits `authorization_endpoint`** from
`/.well-known/openid-configuration` and
`/.well-known/oauth-authorization-server`. There is no hosted `/authorize`
page, no redirect ceremony, and no broker cookie. Generic "sign in with OIDC"
plugins that fetch the discovery document and build an authorization redirect
will fail or hang. Integrate the two server-side calls shown here — `POST
/v1/token` and the JWKS fetch — or vendor one of these examples.

## Shared configuration

Every example reads the same environment variables:

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `KOMISAR_API_URL` | `http://localhost:3000` | Komisar service origin (must equal `API_ORIGIN`; it is the `iss`) |
| `KOMISAR_CLIENT_ID` | `default` | Relying-party client id (the `aud`) |
| `KOMISAR_CLIENT_SECRET` | `dev-client-secret-change-me` | Relying-party secret — server-side only |
| `PORT` | `4000` | Port the example RP listens on |
| `KOMISAR_REDIRECT_URI` | `http://localhost:4000/callback` | The `redirect_uri` the browser ceremony was bound to |

`redirect_uri` must match the value the browser ceremony was started with
character-for-character, or the exchange returns `400 invalid_grant`.

Run a Komisar API (`pnpm -F @komisar/api dev` or the Docker quickstart in the
repository root), point a `<komisar-login>` element at it and at your example's
`/callback`, then run the example.
