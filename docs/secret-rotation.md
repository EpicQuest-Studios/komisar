# Secret rotation and migration

How to rotate every deployment secret Komisar consumes, ordered from easiest
to most involved: the JWKS encryption key (delete-and-regenerate), the two
static API credentials (`OPERATOR_TOKEN`, `CLIENT_SECRET`), and the
pairwise-subject pepper (`APP_SUB_PEPPER`), which requires a coordinated data
migration.

Universal rules:

- Never log `CLIENT_SECRET`, `OPERATOR_TOKEN`, `APP_SUB_PEPPER`,
  `JWKS_ENCRYPTION_KEY`, recovery codes, invite tokens,
  authorization codes, email OTPs/verification tokens, or private JWKS
  material.
- Production startup rejects the shipped development defaults and enforces
  stronger minimums: `OPERATOR_TOKEN`, `APP_SUB_PEPPER`, and
  `JWKS_ENCRYPTION_KEY` need 24+ characters and `CLIENT_SECRET` 16+.
- Generate replacements with a CSPRNG — for example
  `openssl rand -base64 48` — and store them in your secret manager.

## Credential map

| Secret | What it authorizes/derives | Rotation cost |
| --- | --- | --- |
| `CLIENT_ID` + `CLIENT_SECRET` | `POST /v1/token` and the RP-credentialed `/v1/inline/*` on-behalf-of endpoints (`password/set`, `email/verify/start`) | Restart; see [below](#operator_token-and-client_secret-rotation). Changing `CLIENT_ID` itself is a [subject migration](#app_sub_pepper-migration-runbook). |
| `OPERATOR_TOKEN` | The operator surface — `/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/audit`, `/v1/stats`, `/metrics` | Restart; [below](#operator_token-and-client_secret-rotation) |
| `APP_SUB_PEPPER` | Pairwise `sub` derivation and `recovery_codes` HMAC digests | [Data migration runbook](#app_sub_pepper-migration-runbook) |
| `JWKS_ENCRYPTION_KEY` | AES-256-GCM envelope encryption of the stored ES256 private JWK | [Delete-and-regenerate](#jwks_encryption_key-rotation) with a new `kid` |

## JWKS_ENCRYPTION_KEY rotation

The ES256 keypair is generated once at first boot. The private JWK is stored
in `jwks_keys.private_jwk` as an AES-256-GCM envelope whose key-encryption key
is `SHA-256("komisar-jwks-kek-v1:" + JWKS_ENCRYPTION_KEY)`.

There is no in-place re-wrap: a stored envelope can only be decrypted under
the KEK it was written with, so changing `JWKS_ENCRYPTION_KEY` while the old
row exists makes `ensureSigningKey` fail at boot. Rotating the KEK therefore
means discarding the wrapped key and letting the API generate a fresh ES256
keypair under the new secret — the `kid` changes and unexpired `id_token`s
(120 s max) minted by the old pair become unverifiable, so schedule a brief
low-traffic window.

Procedure:

1. Delete the stored key row: `DELETE FROM jwks_keys;` (the table holds one
   active row; deleting it is safe because signing keys are regenerated on
   demand).
2. Set `JWKS_ENCRYPTION_KEY` to the new secret and restart the API. On boot,
   `ensureSigningKey` generates a fresh keypair encrypted under the new KEK;
   on PostgreSQL the `jwksBootstrap` advisory lock serializes the insert so
   simultaneous pod boots converge on one key.
3. Verify: `GET /readyz` is `200`, `POST /v1/token` signs tokens, and
   `/.well-known/jwks.json` serves the new `kid`.
4. Retire the old secret from the secret manager.

Failure modes:

- **`JWKS_ENCRYPTION_KEY` changed with the old row still present** — the
  stored envelope is undecryptable and boot-time `ensureSigningKey` throws.
  Either restore the previous `JWKS_ENCRYPTION_KEY` value, or delete the
  `jwks_keys` row and restart to force generation of a fresh keypair (the
  `kid` changes and unexpired `id_token`s become unverifiable).
- **The same procedure covers rotating the signing keypair itself** —
  deleting the `jwks_keys` row always regenerates a fresh ES256 pair at the
  next boot or first signing request.

## OPERATOR_TOKEN and CLIENT_SECRET rotation

Both are single static environment values compared in constant time per
request; nothing is persisted to the database, and **only one value is
accepted at a time** — there is no dual-credential grace window. Rotation is a
configuration change plus process restart.

1. Store the new value in your secret manager.
2. Update the environment and restart the API. On multi-pod PostgreSQL
   deployments a rolling restart is fine, but during the rollout old pods
   accept the old credential and new pods accept only the new one — schedule
   the window so callers can tolerate seconds of `401`s, or use a brief
   maintenance window.
3. Switch every caller to the new value:
   - **`OPERATOR_TOKEN` consumers**: RP-backend session pollers
     (`/v1/audit`, `/v1/users/resolve`, `/v1/users/{sub}/credentials`), admin
     tooling, CI jobs, and `komisarctl` profiles
     (`KOMISAR_OPERATOR_TOKEN` / `operatorTokenEnv` or `--operator-token`).
   - **`CLIENT_SECRET` consumers**: the RP backend's `/v1/token` exchange
     (`client_secret` body field or HTTP Basic), RP on-behalf-of calls to
     `/v1/inline/password/set` and `/v1/inline/email/verify/start`, and
     `komisarctl` profiles (`KOMISAR_CLIENT_SECRET` / `clientSecretEnv`).
4. Verify: a `POST /v1/token` exchange succeeds with the new secret, and an
   operator call (e.g. `GET /v1/stats`) succeeds with the new token.
5. Retire the old value from the secret manager.

Callers holding the old credential get `401 invalid_client` (RP endpoints) or
`401 unauthorized` (operator endpoints); in-flight browser ceremonies are
unaffected because they never carry these credentials — only the final
`/v1/token` exchange does, and a failed exchange is recoverable by retrying
the ceremony.

**`CLIENT_ID` caveat:** the client *id* — not the secret — is an input to
`derivePairwiseSub`. Changing `CLIENT_ID` rotates every pairwise `sub`
exactly like rotating `APP_SUB_PEPPER`; use the
[runbook below](#app_sub_pepper-migration-runbook) instead of this section.

## APP_SUB_PEPPER migration runbook

`sub = base64url(HMAC-SHA256(APP_SUB_PEPPER, "v1" ‖ CLIENT_ID ‖ userIdBytes))`
— a deterministic pairwise subject, stable for this deployment/client pair
and unlinkable elsewhere (`packages/crypto`: `derivePairwiseSub`).
`userIdBytes` decodes the internal user id: hex for UUIDv7 rows, base64url
for legacy handles.

**Rotating the pepper changes every user's `sub`.** There is no
`APP_SUB_PEPPER_PREVIOUS` analogue — the instant the environment flips, the
old subject space stops resolving. Plan a coordinated cutover.

### Blast radius

Pepper-keyed persisted state:

| Structure | Keying | Effect of rotation |
| --- | --- | --- |
| `users.pairwise_sub` | stored `derivePairwiseSub` output, `UNIQUE` + indexed | Goes stale; must be rewritten or nulled — the lazy backfill in `resolveUserBySubInDb` only repairs `NULL` rows, so stale non-null rows never self-heal |
| `recovery_codes.code_hmac` | `HMAC-SHA256(APP_SUB_PEPPER, code)` | Every digest becomes unmatchable. One-way: **cannot be re-indexed** — codes must be re-issued |
| `audit_events.actor` / `.target` | historical rows embed old subs | Left unchanged; keep the mapping table for forensic correlation |
| Live `id_token`s | minted with old sub | Expire in ≤120 s; bearer-authorized calls carrying them then fail `401 unauthorized` |
| RP-side data | sessions, foreign keys, caches keyed by `sub` | Orphaned unless migrated with the mapping |

What survives untouched: internal `users.id` and every foreign key to it
(`webauthn_credentials`, `password_credentials`, `user_roles`, `user_groups`,
`email_verifications.user_id`, `auth_requests.user_id`,
`registration_invites.consumed_by_user_id`), password hashes, JWKS
material, and all unkeyed SHA-256 digests — `email_verifications.token_hash`,
`authorization_codes.code_hash`, `registration_invites.token_hash`, and
`pow_challenges` use plain `SHA-256`, so in-flight email challenges and codes
remain technically consumable. Because they are short-lived anyway
(`EMAIL_VERIFICATION_TTL_SECONDS`, 5-minute ceremonies), purge pending
`auth_requests`, `authorization_codes`, `email_verifications`, and
`pow_challenges` at cutover for hygiene. Passkey assertions resolve by
credential id, so passkey sign-in works throughout — it simply mints tokens
carrying the *new* `sub`.

The two visible breakages for clients:

- **Recovery codes die permanently** — `/v1/inline/recover/*` starts
  returning `400 invalid_code` for every pre-rotation code.
- **Every old `sub` reference dies** — RP sessions keyed by `sub` orphan,
  on-behalf-of calls passing `sub` (`/v1/inline/password/set`,
  `/v1/inline/email/verify/start`) return `404 not_found`, and
  operator/`resolve` lookups by old sub fail until the column is rewritten.

### Step 0 — decide whether a migration is even needed

For disposable environments (dev, staging, preview), wiping the database and
re-registering is almost always cheaper than this runbook. Migrate only when
user accounts must survive.

### Step 1 — pre-compute the `old_sub → new_sub` mapping

Before touching the environment, export every user id and stored subject:

```sql
SELECT id, pairwise_sub FROM users;
```

Then compute the mapping with the same derivation the service uses
(`@komisar/crypto`'s `derivePairwiseSub`); shown here as a portable Node
script with no repo dependency:

```ts
import { createHmac } from "node:crypto";
import { writeFileSync } from "node:fs";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const userIdBytes = (id: string): Buffer =>
  UUID_RE.test(id)
    ? Buffer.from(id.replace(/-/g, ""), "hex")
    : Buffer.from(id, "base64url");
const deriveSub = (pepper: string, clientId: string, id: string): string =>
  createHmac("sha256", pepper)
    .update("v1")
    .update(clientId)
    .update(userIdBytes(id))
    .digest("base64url");

const OLD_PEPPER = process.env.OLD_APP_SUB_PEPPER!;
const NEW_PEPPER = process.env.NEW_APP_SUB_PEPPER!;
const CLIENT_ID = process.env.CLIENT_ID!; // subs change if CLIENT_ID changes

// rows: [{ id, pairwise_sub }] from the SELECT above
const mapping = rows.map((row) => ({
  id: row.id,
  old_sub:
    row.pairwise_sub ?? deriveSub(OLD_PEPPER, CLIENT_ID, row.id),
  new_sub: deriveSub(NEW_PEPPER, CLIENT_ID, row.id),
}));
writeFileSync("sub-mapping.json", JSON.stringify(mapping, null, 2));
```

Store `sub-mapping.json` like a credential: subs are pseudonymous, but the
mapping correlates old and new identities and defeats the point of pairwise
subjects if it leaks. Delete it once the migration is verified (after any
rollback window).

### Step 2 — migrate application-side foreign keys

Komisar-side, rewrite the indexed column from the mapping (one `UPDATE` per
row; the new values are unique, so the `UNIQUE` constraint is not a hazard):

```sql
UPDATE users SET pairwise_sub = :new_sub WHERE id = :id;
```

A cheaper alternative for small deployments is `UPDATE users SET
pairwise_sub = NULL` and letting `resolveUserBySubInDb` lazily re-derive and
backfill each row under the new pepper on first lookup — at the cost of a
table scan per resolution until every active user has signed in once.

RP-side, walk the mapping through everything keyed by `sub`:

- Session records (the `sub` index described in
  [architecture-and-sessions.md](architecture-and-sessions.md)) — either
  re-key `sess:by-sub:<old_sub>` records to the new sub, or terminate all
  sessions and let users re-authenticate. Re-authentication is the simpler
  correctness story; correlate the fresh `sub` back to the account via the
  mapping, or via `preferred_username` / verified `email` claims.
- Application tables with a `sub` column (profiles, orders, audit logs).
- Caches, denormalized copies, and anything matching `user:<sub>` audit
  targets.

### Step 3 — re-issue recovery codes

Stored `code_hmac` digests cannot be re-keyed — the HMAC is one-way and the
raw `pkr-…` codes live only with users. Plan replacement instead of
migration:

1. Purge the dead rows at cutover (`DELETE FROM recovery_codes` or consume
   them) so orphaned digests do not linger.
2. Re-issue per user. Users who can still sign in (passkey/password sign-in
   is unaffected by the pepper flip) can self-serve through
   `POST /v1/inline/account/recovery-codes/rotate` — bearer `id_token` with a
   fresh `auth_time` — which consumes every stale digest and mints ten fresh
   `pkr-…` codes under the new pepper, shown once. For bulk re-issue, an
   operator script works too: generate ten `pkr-…` codes, insert rows with
   `code_hmac = hmacSha256(NEW_PEPPER, code)` keyed to the internal `user_id`
   (not the sub), and deliver the codes through a verified channel — inside
   the authenticated RP app after next sign-in, or over the user's verified
   email.
3. Tell users their previous codes are dead and passkey/password sign-in is
   unaffected. Because sign-in still works, locked-out users are rare — only
   accounts whose *sole* remaining credential was a recovery code (none, by
   construction) are affected.

### Step 4 — coordinated cutover

There is no overlap window where both peppers work, so sequence tightly —
ideally in a low-traffic maintenance window:

1. Freeze deploys and finish Steps 1–3's preparation (mapping computed, RP
   migration scripts staged, re-issue script staged).
2. Flip `APP_SUB_PEPPER` on every pod and restart together. A straggler pod
   on the old pepper derives old subs and fails new-sub lookups; on
   PostgreSQL, prefer `rollout restart` with a short surge window rather
   than letting pods drift.
3. Immediately run the `users.pairwise_sub` rewrite (Step 2). Between the
   flip and the rewrite, indexed lookups by *new* sub miss and lazy fallback
   only scans `NULL` rows — keep this gap to seconds.
4. Apply the RP-side migrations (session re-key or session flush, FK
   updates).
5. Run the recovery-code re-issue script.
6. Lift the freeze.

Rollback: keep the old pepper and the mapping until verification passes.
Rollback is `APP_SUB_PEPPER=<old>` + restart + restore `pairwise_sub` from
the mapping (`old_sub` column) + revert the RP-side key migration. Recovery
codes are the one irreversible step — re-issued codes must be regenerated
again under the old pepper on rollback.

### Verification checklist

- `GET /v1/users/resolve?identifier=<new_sub>` returns the expected user.
- A canary passkey sign-in mints an `id_token` whose `sub` is the *new* sub.
- `GET /v1/users?limit=…` returns descriptors keyed by new subs; audit
  events record new-sub actors/targets.
- A re-issued recovery code completes `/v1/inline/recover/*` end to end.
- RP sessions resolve post-cutover; no orphaned `sess:by-sub` entries.
- `sub-mapping.json` and the old pepper are securely destroyed after the
  rollback window.

## Related documents

- [README.md](../README.md) — configuration reference and security notes.
- [account-management.md](account-management.md) — recovery-code lifecycle
  and the operator/RP/end-user credential split.
- [architecture-and-sessions.md](architecture-and-sessions.md) — session
  records keyed by `sub` (what your RP must migrate).
- [openapi/openapi.yaml](../openapi/openapi.yaml) — endpoint contract.
