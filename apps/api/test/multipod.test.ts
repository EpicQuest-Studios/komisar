import { describe, expect, it } from "vitest";
import { randomBytes, randomUUID } from "node:crypto";
import { envSchema } from "@komisar/config";
import {
  POSTGRES_SCHEMA_DDL,
  consumeAuthorizationCode,
  consumeRecoveryCode,
  consumeRegistrationInvite,
  createDb,
  databaseDialectForUrl,
  deleteCredentialForUser,
  deleteRegistrationInvite,
  deleteCredentialsForUserExcept,
  findActiveRegistrationInviteByTokenHash,
  getAuthRequest,
  getRegistrationInviteById,
  getUserById,
  insertAuthRequest,
  insertAuthorizationCode,
  insertCredential,
  insertRecoveryCodes,
  insertRegistrationInvite,
  insertUser,
  listCredentialsForUser,
  listRegistrationInvites,
  ping,
  pruneExpired,
  setAuthRequestStatus,
  touchCredential,
  updateAuthRequest,
  updateCredentialCounter,
  withTx,
} from "@komisar/db";
import { createPostgresRateLimiter } from "@komisar/ratelimit";
import { ensureSigningKey, loadPublicJwks } from "../src/lib/jwks.js";

const PEPPER = "dev-only-change-me-32-bytes-minimum!!";

describe("dual-backend database selection and atomic primitives", () => {
  it("selects sqlite by default and postgres only for postgres URLs", () => {
    expect(databaseDialectForUrl(":memory:")).toBe("sqlite");
    expect(databaseDialectForUrl("./data/komisar.db")).toBe("sqlite");
    expect(databaseDialectForUrl("file:./data/komisar.db")).toBe("sqlite");
    expect(databaseDialectForUrl("postgres://user:secret@db:5432/app")).toBe("postgres");
    expect(databaseDialectForUrl("postgresql://user:secret@db:5432/app")).toBe("postgres");

    const env = envSchema.parse({
      NODE_ENV: "test",
      DATABASE_URL: "postgresql://user:secret@db:5432/app",
      DB_POOL_MAX: "17",
    });
    expect(env.DB_POOL_MAX).toBe(17);
    expect(envSchema.safeParse({ NODE_ENV: "test", DATABASE_URL: "mysql://db/app" }).success).toBe(false);

    expect(POSTGRES_SCHEMA_DDL).toContain("CREATE UNLOGGED TABLE IF NOT EXISTS ratelimit_counters");
    expect(POSTGRES_SCHEMA_DDL).toContain("public_key BYTEA NOT NULL");
    expect(POSTGRES_SCHEMA_DDL).toContain("created_at BIGINT NOT NULL");
    expect(POSTGRES_SCHEMA_DDL).toContain("CREATE TABLE IF NOT EXISTS registration_invites");
    expect(POSTGRES_SCHEMA_DDL).toContain("token_hash BYTEA NOT NULL UNIQUE");
    expect(POSTGRES_SCHEMA_DDL).toContain("consumed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL");
    expect(POSTGRES_SCHEMA_DDL).toContain("pairwise_sub TEXT UNIQUE");
    expect(POSTGRES_SCHEMA_DDL).toContain("CREATE TABLE IF NOT EXISTS roles");
    expect(POSTGRES_SCHEMA_DDL).toContain("CREATE TABLE IF NOT EXISTS groups");
    expect(POSTGRES_SCHEMA_DDL).toContain("user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE");
    expect(POSTGRES_SCHEMA_DDL).toContain("role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE");
    expect(POSTGRES_SCHEMA_DDL).toContain("group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE");
  });

  it("serializes async sqlite transactions and makes consume/update primitives single-winner", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId });
      await Promise.all(
        Array.from({ length: 8 }, () =>
          withTx(db, async (tx) => {
            await insertAuthRequest(tx, {
              id: randomUUID(),
              userId,
              kind: "register",
              challenge: randomBytes(32),
              origin: "http://localhost:4000",
              expiresAt: Date.now() + 60_000,
            });
            await new Promise((resolve) => setTimeout(resolve, 2));
          }),
        ),
      );
      expect(
        (await db.get<{ count: number }>("SELECT CAST(count(*) AS integer) AS count FROM auth_requests"))?.count,
      ).toBe(8);

      const requestId = randomUUID();
      await insertAuthRequest(db, {
        id: requestId,
        userId,
        kind: "auth",
        challenge: randomBytes(32),
        origin: "http://localhost:4000",
        expiresAt: Date.now() + 60_000,
      });
      const statuses = await Promise.all(
        Array.from({ length: 4 }, () => setAuthRequestStatus(db, requestId, "approved", "pending")),
      );
      expect(statuses.filter(Boolean)).toHaveLength(1);

      await insertAuthorizationCode(db, {
        id: randomUUID(),
        authRequestId: requestId,
        codeHash: randomBytes(32),
        expiresAt: Date.now() + 60_000,
      });
      const codeRow = await db.get<{ id: string }>(
        "SELECT id FROM authorization_codes WHERE auth_request_id = ?",
        requestId,
      );
      const codeConsumptions = await Promise.all(
        Array.from({ length: 4 }, () => consumeAuthorizationCode(db, codeRow!.id)),
      );
      expect(codeConsumptions.filter(Boolean)).toHaveLength(1);

      const hmac = randomBytes(32);
      await insertRecoveryCodes(db, userId, [{ id: randomUUID(), codeHmac: hmac }]);
      const recovery = await db.get<{ id: string }>(
        "SELECT id FROM recovery_codes WHERE code_hmac = ?",
        hmac,
      );
      const recoveryConsumptions = await Promise.all(
        Array.from({ length: 4 }, () => consumeRecoveryCode(db, recovery!.id)),
      );
      expect(recoveryConsumptions.filter(Boolean)).toHaveLength(1);

      const credentialId = randomBytes(12).toString("base64url");
      await insertCredential(db, {
        id: randomUUID(),
        userId,
        credentialId,
        publicKey: new Uint8Array([4, 1, 2]),
        counter: 1,
      });
      const counterUpdates = await Promise.all(
        Array.from({ length: 4 }, () => updateCredentialCounter(db, credentialId, 2)),
      );
      expect(counterUpdates.filter(Boolean)).toHaveLength(1);
      expect(await updateCredentialCounter(db, credentialId, 2)).toBe(false);
    } finally {
      await db.close();
    }
  });

  it("stores, lists, atomically consumes, and revokes registration invites", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId });
      const inviteId = randomUUID();
      const tokenHash = randomBytes(32);
      await insertRegistrationInvite(db, {
        id: inviteId,
        tokenHash,
        label: "database primitive",
        expiresAt: Date.now() + 60_000,
      });

      expect((await findActiveRegistrationInviteByTokenHash(db, tokenHash))?.id).toBe(inviteId);
      const listed = await listRegistrationInvites(db);
      expect(listed.map((row) => row.id)).toContain(inviteId);
      expect(listed.find((row) => row.id === inviteId)?.label).toBe("database primitive");

      const consumptions = await Promise.all(
        Array.from({ length: 6 }, () => consumeRegistrationInvite(db, inviteId, userId)),
      );
      expect(consumptions.filter(Boolean)).toHaveLength(1);
      const consumed = await getRegistrationInviteById(db, inviteId);
      expect(consumed?.consumed_at).not.toBeNull();
      expect(consumed?.consumed_by_user_id).toBe(userId);
      expect(await findActiveRegistrationInviteByTokenHash(db, tokenHash)).toBeUndefined();
      expect(await consumeRegistrationInvite(db, inviteId, userId)).toBe(false);
      expect(await deleteRegistrationInvite(db, inviteId)).toBe(false);

      const revokedId = randomUUID();
      await insertRegistrationInvite(db, {
        id: revokedId,
        tokenHash: randomBytes(32),
        expiresAt: Date.now() + 60_000,
      });
      expect(await deleteRegistrationInvite(db, revokedId)).toBe(true);
      expect(await getRegistrationInviteById(db, revokedId)).toBeUndefined();

      const expiredId = randomUUID();
      const expiredHash = randomBytes(32);
      await insertRegistrationInvite(db, {
        id: expiredId,
        tokenHash: expiredHash,
        expiresAt: Date.now() - 1,
      });
      expect(await findActiveRegistrationInviteByTokenHash(db, expiredHash)).toBeUndefined();
      expect(await consumeRegistrationInvite(db, expiredId, userId)).toBe(false);
    } finally {
      await db.close();
    }
  });

  it("supports credential revocation, last-used tracking, and auth-request patching", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId });
      const addCred = (credentialId: string) =>
        insertCredential(db, {
          id: randomUUID(),
          userId,
          credentialId,
          publicKey: new Uint8Array([4, 1, 2]),
          counter: 0,
          deviceName: `dev-${credentialId}`,
        });
      await addCred("cred-a");
      await addCred("cred-b");

      expect(await touchCredential(db, "cred-a", 111_000)).toBe(true);
      const rows = await listCredentialsForUser(db, userId);
      expect(rows.find((row) => row.credential_id === "cred-a")?.last_used_at).toBe(111_000);
      expect(rows.find((row) => row.credential_id === "cred-a")?.device_name).toBe("dev-cred-a");
      expect(rows.find((row) => row.credential_id === "cred-b")?.last_used_at).toBeNull();

      expect(await deleteCredentialsForUserExcept(db, userId, "cred-b")).toBe(1);
      expect((await listCredentialsForUser(db, userId)).map((row) => row.credential_id)).toEqual([
        "cred-b",
      ]);
      expect(await deleteCredentialForUser(db, userId, "cred-b")).toBe(true);
      expect(await deleteCredentialForUser(db, userId, "cred-b")).toBe(false);

      const requestId = randomUUID();
      await insertAuthRequest(db, {
        id: requestId,
        userId,
        kind: "credential_add",
        challenge: randomBytes(32),
        origin: "http://localhost:4000",
        sessionBinding: "a".repeat(64),
        context: { phase: "assert" },
        expiresAt: Date.now() + 60_000,
      });
      const newChallenge = randomBytes(32);
      expect(
        await updateAuthRequest(db, requestId, {
          challenge: newChallenge,
          sessionBinding: "b".repeat(64),
          context: { phase: "create" },
        }),
      ).toBe(true);
      const patched = await getAuthRequest(db, requestId);
      expect(patched?.session_binding).toBe("b".repeat(64));
      expect(Buffer.from(patched!.challenge).equals(newChallenge)).toBe(true);
      expect(JSON.parse(patched!.context).phase).toBe("create");

      // The pending guard blocks patching settled ceremonies.
      expect(await setAuthRequestStatus(db, requestId, "approved", "pending")).toBe(true);
      expect(await updateAuthRequest(db, requestId, { userId })).toBe(false);
    } finally {
      await db.close();
    }
  });

  it("converges concurrent ensureSigningKey calls on one active ES256 key", async () => {
    const db = await createDb(":memory:");
    try {
      const keys = await Promise.all(Array.from({ length: 8 }, () => ensureSigningKey(db, PEPPER)));
      expect(new Set(keys.map((key) => key.kid)).size).toBe(1);
      expect(
        (await db.get<{ count: number }>(
          "SELECT CAST(count(*) AS integer) AS count FROM jwks_keys WHERE status = 'active'",
        ))?.count,
      ).toBe(1);
      expect((await loadPublicJwks(db, true)).map((key) => key.kid)).toEqual([keys[0]!.kid]);
    } finally {
      await db.close();
    }
  });
});

interface FakeCounterRow {
  count: number;
  expires_at: number;
}

function createFakePostgresCounterDb() {
  const rows = new Map<string, FakeCounterRow>();
  return {
    dialect: "postgres",
    rows,
    async get<T>(sql: string, ...params: (string | number | Uint8Array | null)[]): Promise<T | undefined> {
      if (!sql.includes("ratelimit_counters")) throw new Error("unexpected query");
      const bucket = String(params[0]);
      const newExpiresAt = Number(params[1]);
      const now = Number(params[2]);
      const existing = rows.get(bucket);
      if (!existing || existing.expires_at <= now) {
        const row = { count: 1, expires_at: newExpiresAt };
        rows.set(bucket, row);
        return { ...row } as T;
      }
      existing.count += 1;
      return { ...existing } as T;
    },
  };
}

describe("PostgreSQL shared rate limiter", () => {
  it("shares one atomic counter across independent limiter instances", async () => {
    const fake = createFakePostgresCounterDb();
    const a = createPostgresRateLimiter(fake);
    const b = createPostgresRateLimiter(fake);
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) => (i % 2 === 0 ? a : b).check("shared-key", 5, 60)),
    );
    expect(results.filter((remaining) => remaining >= 0)).toHaveLength(5);
    expect(results.filter((remaining) => remaining === -1)).toHaveLength(3);
    expect(fake.rows.get("shared-key")?.count).toBe(8);
  });

  it("falls back to bounded in-memory limiting when postgres is transiently unavailable", async () => {
    const broken = {
      dialect: "postgres",
      async get<T>(): Promise<T | undefined> {
        throw new Error("database unavailable");
      },
    };
    const limiter = createPostgresRateLimiter(broken, { fallbackMaxEntries: 10 });
    expect(await limiter.check("fallback", 2, 60)).toBe(1);
    expect(await limiter.check("fallback", 2, 60)).toBe(0);
    expect(await limiter.check("fallback", 2, 60)).toBe(-1);
    expect(() => createPostgresRateLimiter({ dialect: "sqlite", get: broken.get })).toThrow(
      "requires a postgres",
    );
  });
});

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;
const describePostgres = TEST_POSTGRES_URL ? describe : describe.skip;

describePostgres("PostgreSQL integration (TEST_POSTGRES_URL)", () => {
  it("refuses to bootstrap when current_schema does not match the configured schema", async () => {
    const url = TEST_POSTGRES_URL!;
    // The test database user defaults to public, so expecting a different
    // schema must fail before any DDL runs; expecting public must succeed.
    await expect(
      createDb(url, { postgresPoolMax: 1, postgresSchema: "definitely_not_public" }),
    ).rejects.toThrow(/schema mismatch/i);
    const db = await createDb(url, { postgresPoolMax: 1, postgresSchema: "public" });
    try {
      expect(await ping(db)).toBe(true);
    } finally {
      await db.close();
    }
  });

  it("bootstraps DDL, transactions, JWKS convergence, shared rate limits, and janitor cleanup", async () => {
    const url = TEST_POSTGRES_URL!;
    const db = await createDb(url, { postgresPoolMax: 3 });
    let second: Awaited<ReturnType<typeof createDb>> | undefined;
    try {
      expect(db.dialect).toBe("postgres");
      expect(await ping(db)).toBe(true);
      expect(db.databasePath).not.toContain("testpass");
      const userId = randomUUID();
      await withTx(db, async (tx) => {
        await insertUser(tx, { id: userId });
        await withTx(tx, async (nested) => {
          await nested.run("UPDATE users SET status = ? WHERE id = ?", "active", userId);
        });
      });
      expect((await getUserById(db, userId))?.id).toBe(userId);

      second = await createDb(url, { postgresPoolMax: 3 });
      const keys = await Promise.all([
        ensureSigningKey(db, PEPPER),
        ensureSigningKey(second, PEPPER),
        ensureSigningKey(db, PEPPER),
        ensureSigningKey(second, PEPPER),
      ]);
      expect(new Set(keys.map((key) => key.kid)).size).toBe(1);
      expect(
        (await db.get<{ count: number }>(
          "SELECT CAST(count(*) AS integer) AS count FROM jwks_keys WHERE status = 'active'",
        ))?.count,
      ).toBe(1);

      const bucket = `it-${randomUUID()}`;
      const a = createPostgresRateLimiter(db);
      const b = createPostgresRateLimiter(second);
      const limited = await Promise.all(
        Array.from({ length: 8 }, (_, i) => (i % 2 === 0 ? a : b).check(bucket, 5, 60)),
      );
      expect(limited.filter((remaining) => remaining >= 0)).toHaveLength(5);
      expect(limited.filter((remaining) => remaining === -1)).toHaveLength(3);

      const inviteId = randomUUID();
      await insertRegistrationInvite(db, {
        id: inviteId,
        tokenHash: randomBytes(32),
        expiresAt: Date.now() + 60_000,
      });
      const inviteConsumptions = await Promise.all(
        Array.from({ length: 8 }, (_, i) =>
          consumeRegistrationInvite(i % 2 === 0 ? db : second!, inviteId, userId),
        ),
      );
      expect(inviteConsumptions.filter(Boolean)).toHaveLength(1);
      expect((await getRegistrationInviteById(db, inviteId))?.consumed_by_user_id).toBe(userId);

      const expiredBucket = `expired-${randomUUID()}`;
      await db.run(
        "INSERT INTO ratelimit_counters (bucket, count, expires_at, updated_at) VALUES (?, 1, ?, ?)",
        expiredBucket,
        Date.now() - 1,
        Date.now() - 1,
      );
      const report = await pruneExpired(db);
      expect(report.rateLimitCounters).toBeGreaterThanOrEqual(1);
      expect(
        await db.get("SELECT bucket FROM ratelimit_counters WHERE bucket = ?", expiredBucket),
      ).toBeUndefined();
    } finally {
      await second?.close();
      await db.close();
    }
  }, 30_000);
});
