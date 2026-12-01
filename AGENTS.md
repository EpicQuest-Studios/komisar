# Komisar — agent notes

Product overview: **README.md**. Public API truth: **openapi/openapi.yaml**. SQLite truth: **packages/db/schema.sql**.

## Commands

- `pnpm install` — install workspace deps
- `pnpm dev` — turbo dev: API on :3000 and demo RP on :4000
- `pnpm build` / `pnpm typecheck` / `pnpm lint` / `pnpm test`
- `pnpm -F @komisar/api dev` — API only (uses `apps/api/.env` when present)
- `pnpm -F @komisar/demo dev` — demo relying party only (uses `apps/demo/.env` when present)
- `pnpm -F @komisar/cli build` — build `apps/cli/dist/komisarctl`
- Docker single-node quickstart: `docker compose -f infra/docker/docker-compose.yml up --build`
- Docker multi-pod PostgreSQL example: `docker compose -f infra/docker/docker-compose.multipod.yml up --build`

Tests run on `:memory:` SQLite by default and must not require external services. PostgreSQL integration tests may be opt-in via `TEST_POSTGRES_URL`; do not add Redis, workers, or other service-dependent required tests. GitHub Actions CI lives in `.github/workflows/ci.yml` (Node.js 26 + Go 1.26).

## Workspace layout & hard rules

- Workspace packages: `packages/config`, `packages/contracts`, `packages/crypto`, `packages/db`, `packages/ratelimit`, `sdks/web` (`@komisar/sdk-web`), `apps/api`, `apps/demo`, and `apps/cli` (`komisarctl`).
- Single tenant only: one `CLIENT_ID`/`CLIENT_SECRET` pair (only `/v1/token` + `/v1/inline/*` on-behalf-of endpoints) and one `OPERATOR_TOKEN` bearer credential (admin/operator surface) per deployment.
- Inline-first only: no hosted `/authorize` or HTML ceremony/cookie-binding surface.
- Keep `packages/db/schema.sql` byte-identical to `SQLITE_SCHEMA_DDL` in `packages/db/src/ddl.ts`; tests enforce parity.
- `packages/*` import zero internal packages.
- `sdks/*` import `@komisar/contracts` only or zero internal packages.
- `apps/*` import `packages/*` only, never other apps or SDK source.
- `packages/db` uses built-in `node:sqlite` for SQLite and `postgres` (`postgres.js`) for PostgreSQL; do not add other database drivers. Schema convergence at boot uses the schema reconciler on both backends: `@epicquest-studios/schema-reconciler-postgresql` on `POSTGRES_SCHEMA_DDL` for the `DB_SCHEMA` namespace and `@epicquest-studios/schema-reconciler-sqlite` on `SQLITE_SCHEMA_DDL` for the SQLite `main` namespace (both replay the desired script in a scratch namespace and diff catalogs; PostgreSQL locks via the namespace advisory lock, SQLite via a `BEGIN IMMEDIATE` transaction; default policy — destructive/unsupported changes fail startup rather than drop data). The SQLite desired script anchors object names to `${namespace}` at bootstrap because SQLite has no session-default schema. The PostgreSQL role needs `CREATE ON DATABASE` for the scratch schema. `packages/db/src/reconciler-pgjs.ts` adapts `postgres.Sql` and `packages/db/src/reconciler-sqlite.ts` adapts the shared `DatabaseSync` (non-closing) to the reconciler's `SqlDataSource` SPI; `PostgresJsDataSource` and `NonClosingSqliteDataSource` are exported from `@komisar/db` for reuse.
- Zero-PII by default: `PASSWORD_AUTH_ENABLED` and `EMAIL_AUTH_ENABLED` are opt-in; never require email/PII for passkey-only accounts and never link identities by unverified email.
- Push payloads/Tier-A authenticator work are out of scope for this repository.
- Proof-of-work is optional and off by default: `POW_ENABLED`/`POW_PROTECT` gate unauthenticated initiation endpoints per flow group (login/register/recovery/password/email). Challenges are single-use, atomically consumed; the gate runs after cheap validation and rate limits but before password hashing, email dispatch, or row writes.
- Never log `CLIENT_SECRET`, `OPERATOR_TOKEN`, passwords, password hashes, invite tokens, recovery codes, authorization codes, email OTPs/verification tokens, or private JWKS material.

## Implementation notes

- `withTx(db, fn)` is async. SQLite top-level transactions are serialized on the shared `DatabaseSync` connection and nested transactions use SAVEPOINTs; PostgreSQL transactions use `sql.begin`/`sql.savepoint`.
- Timestamps in SQLite are epoch milliseconds.
- `rpId` for inline ceremonies is `new URL(redirect_uri).hostname`.
- `ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY)` must run on API boot and in test harness setup. `APP_SUB_PEPPER` derives pairwise subjects only; changing `JWKS_ENCRYPTION_KEY` makes the stored JWKS key undecryptable and requires deleting the `jwks_keys` row to regenerate.
- The janitor is `await pruneExpired(db)` on a 60-second `unref()`ed timer; PostgreSQL runs are advisory-lock single-winner and also purge `ratelimit_counters`.
- Sync triad for API changes: `openapi/openapi.yaml`, `apps/api/src/routes/*`, and tests must be updated together.
- `apps/cli` is a Go 1.26 module (`github.com/EpicQuest-Studios/komisar/apps/cli`); its pnpm/turbo scripts are `go build -o dist/komisarctl ./cmd/komisarctl`, `go vet ./...`, and `go test -race ./...`. It uses Bubble Tea v2/Lip Gloss v2 and must keep client secrets, operator tokens, user passwords, and unexpected invite tokens out of output.
- SQLite remains the zero-config single-node default; `postgres://`/`postgresql://` `DATABASE_URL` selects the shared multi-pod PostgreSQL 18 backend (native `UUID` `DEFAULT uuidv7()` keys; `uuidv7()` in `@komisar/crypto` for opaque IDs on both backends). `DB_POOL_MAX` sizes each pod pool.

## Verification

Before completion, run and fix:

```bash
pnpm build && pnpm typecheck && pnpm lint && pnpm test
```
