import { describe, expect, it, vi, afterEach } from "vitest";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes, randomUUID } from "node:crypto";
import {
  DEFAULT_APP_SUB_PEPPER,
  DEFAULT_CLIENT_SECRET,
  DEFAULT_JWKS_ENCRYPTION_KEY,
  DEFAULT_OPERATOR_TOKEN,
  envSchema,
  isOriginAllowed,
  parseAllowedOrigins,
} from "@komisar/config";
import {
  SQLITE_SCHEMA_DDL,
  consumeEmailVerification,
  createDb,
  findActiveEmailVerificationByTokenHash,
  getAuthRequest,
  getUserById,
  insertAuthRequest,
  insertAuditEvent,
  insertEmailVerification,
  insertRegistrationInvite,
  insertUser,
  ping,
  pruneExpired,
} from "@komisar/db";
import { sha256 } from "@komisar/crypto";
import { DiscoveryDocumentSchema } from "@komisar/contracts";
import { createMemoryRateLimiter } from "@komisar/ratelimit";
import {
  ConsoleEmailProvider,
  DisabledEmailProvider,
  WebhookEmailProvider,
  createEmailProvider,
} from "../src/lib/email.js";
import { reqMeta } from "../src/lib/audit.js";
import {
  ensureSigningKey,
  invalidateJwksCache,
  loadSigningKey,
} from "../src/lib/jwks.js";
import { createTestHarness } from "./helpers.js";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("configuration and origin allowlist", () => {
  it("parses development defaults and rejects production development secrets", () => {
    const dev = envSchema.parse({ NODE_ENV: "test", DATABASE_URL: ":memory:" });
    expect(dev.PORT).toBe(3000);
    expect(dev.CLIENT_ID).toBe("default");
    expect(dev.EMAIL_PROVIDER).toBe("disabled");
    expect(dev.REGISTRATION_MODE).toBe("open");
    expect(envSchema.parse({ NODE_ENV: "test", REGISTRATION_MODE: "invite" }).REGISTRATION_MODE).toBe("invite");
    expect(envSchema.parse({ NODE_ENV: "test", REGISTRATION_MODE: "closed" }).REGISTRATION_MODE).toBe("closed");
    expect(envSchema.safeParse({ NODE_ENV: "test", REGISTRATION_MODE: "public" }).success).toBe(false);

    const prod = envSchema.safeParse({
      NODE_ENV: "production",
      CLIENT_SECRET: DEFAULT_CLIENT_SECRET,
      OPERATOR_TOKEN: DEFAULT_OPERATOR_TOKEN,
      APP_SUB_PEPPER: DEFAULT_APP_SUB_PEPPER,
      JWKS_ENCRYPTION_KEY: DEFAULT_JWKS_ENCRYPTION_KEY,
    });
    expect(prod.success).toBe(false);
    if (!prod.success) {
      const paths = prod.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("CLIENT_SECRET");
      expect(paths).toContain("OPERATOR_TOKEN");
      expect(paths).toContain("APP_SUB_PEPPER");
      expect(paths).toContain("JWKS_ENCRYPTION_KEY");
    }

    const goodProd = envSchema.safeParse({
      NODE_ENV: "production",
      CLIENT_SECRET: "prod-secret-with-enough-length",
      OPERATOR_TOKEN: "prod-operator-token-enough!",
      APP_SUB_PEPPER: "prod-pepper-with-enough-length",
      JWKS_ENCRYPTION_KEY: "prod-jwks-key-with-enough-length",
    });
    expect(goodProd.success).toBe(true);
  });

  it("rejects default and short OPERATOR_TOKEN values in production only", () => {
    const prod = {
      NODE_ENV: "production",
      CLIENT_SECRET: "prod-secret-with-enough-length",
      OPERATOR_TOKEN: "prod-operator-token-enough!",
      APP_SUB_PEPPER: "prod-pepper-with-enough-length",
      JWKS_ENCRYPTION_KEY: "prod-jwks-key-with-enough-length",
    };
    expect(envSchema.safeParse(prod).success).toBe(true);
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: DEFAULT_OPERATOR_TOKEN }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.parse({ NODE_ENV: "test", OPERATOR_TOKEN: "sixteen-chars-here" }).OPERATOR_TOKEN,
    ).toBe("sixteen-chars-here");
    expect(
      envSchema.safeParse({ NODE_ENV: "test", OPERATOR_TOKEN: "too-short" }).success,
    ).toBe(false);
    expect(envSchema.parse({ NODE_ENV: "test" }).OPERATOR_TOKEN).toBe(DEFAULT_OPERATOR_TOKEN);
  });

  it("rejects default and short JWKS_ENCRYPTION_KEY values in production", () => {
    const prod = {
      NODE_ENV: "production",
      CLIENT_SECRET: "prod-secret-with-enough-length",
      OPERATOR_TOKEN: "prod-operator-token-enough!",
      APP_SUB_PEPPER: "prod-pepper-with-enough-length",
    };
    // Omitting the key falls back to the development default, which production
    // validation must reject just like an explicitly short key.
    const defaulted = envSchema.safeParse(prod);
    expect(defaulted.success).toBe(false);
    if (!defaulted.success) {
      const paths = defaulted.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("JWKS_ENCRYPTION_KEY");
    }
    expect(
      envSchema.safeParse({ ...prod, JWKS_ENCRYPTION_KEY: DEFAULT_JWKS_ENCRYPTION_KEY }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({ ...prod, JWKS_ENCRYPTION_KEY: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({ ...prod, JWKS_ENCRYPTION_KEY: "jwks-key-with-24+-characters" }).success,
    ).toBe(true);
  });

  it("normalizes comma-separated allowed origins and requires webhook URL", () => {
    const parsed = parseAllowedOrigins(
      "http://localhost:4000/, https://APP.example.com/path,http://localhost:4000",
    );
    expect(parsed.map((origin) => origin.origin)).toEqual([
      "http://localhost:4000",
      "https://app.example.com",
    ]);
    const env = envSchema.parse({
      NODE_ENV: "test",
      ALLOWED_ORIGINS: "https://app.example.com",
    });
    expect(isOriginAllowed(env, "https://app.example.com/callback?x=1")).toBe(true);
    expect(isOriginAllowed(env, "https://evil.example.com")).toBe(false);

    const missingWebhook = envSchema.safeParse({
      NODE_ENV: "test",
      EMAIL_PROVIDER: "webhook",
    });
    expect(missingWebhook.success).toBe(false);
  });

  it("enforces production email provider and webhook URL scheme rules", () => {
    const prod = {
      NODE_ENV: "production",
      CLIENT_SECRET: "prod-secret-with-enough-length",
      OPERATOR_TOKEN: "prod-operator-token-enough!",
      APP_SUB_PEPPER: "prod-pepper-with-enough-length",
      JWKS_ENCRYPTION_KEY: "prod-jwks-key-with-enough-length",
    };
    // EMAIL_AUTH_ENABLED in production accepts only the webhook provider:
    // disabled delivers nothing and console redacts OTPs/tokens.
    for (const provider of ["disabled", "console"]) {
      const parsed = envSchema.safeParse({
        ...prod,
        EMAIL_AUTH_ENABLED: "true",
        EMAIL_PROVIDER: provider,
      });
      expect(parsed.success).toBe(false);
      if (!parsed.success) {
        const paths = parsed.error.issues.map((issue) => issue.path.join("."));
        expect(paths).toContain("EMAIL_PROVIDER");
      }
    }
    expect(
      envSchema.safeParse({
        ...prod,
        EMAIL_AUTH_ENABLED: "true",
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
      }).success,
    ).toBe(true);
    // The same providers stay legal outside production.
    for (const provider of ["disabled", "console"]) {
      expect(
        envSchema.safeParse({
          NODE_ENV: "test",
          EMAIL_AUTH_ENABLED: "true",
          EMAIL_PROVIDER: provider,
        }).success,
      ).toBe(true);
    }

    // Webhook endpoints must be https in production — including loopback —
    // while non-production may use plain http for localhost testing.
    for (const [key, extra] of [
      ["EMAIL_WEBHOOK_URL", { EMAIL_PROVIDER: "webhook" }],
      ["EVENT_WEBHOOK_URL", { EVENT_WEBHOOK_SECRET: "prod-webhook-secret-enough" }],
    ] as const) {
      for (const url of ["http://hooks.internal.example/hook", "http://localhost:9000/hook"]) {
        const parsed = envSchema.safeParse({ ...prod, ...extra, [key]: url });
        expect(parsed.success).toBe(false);
        if (!parsed.success) {
          const paths = parsed.error.issues.map((issue) => issue.path.join("."));
          expect(paths).toContain(key);
        }
      }
      expect(
        envSchema.safeParse({ ...prod, ...extra, [key]: "https://ops.example.com/hook" }).success,
      ).toBe(true);
      expect(
        envSchema.safeParse({
          NODE_ENV: "test",
          ...extra,
          [key]: "http://127.0.0.1:9000/hook",
        }).success,
      ).toBe(true);
    }
  });
});

describe("SQLite zero-config database and janitor", () => {
  it("keeps schema.sql byte-for-byte in sync with runtime DDL and opens file-backed databases", async () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    expect(readFileSync(path.join(repoRoot, "packages/db/schema.sql"), "utf8")).toBe(
      SQLITE_SCHEMA_DDL,
    );

    const dir = mkdtempSync(path.join(os.tmpdir(), "komisar-db-"));
    try {
      const filename = path.join(dir, "nested", "komisar.db");
      const db = await createDb(filename);
      expect(await ping(db)).toBe(true);
      await insertUser(db, { id: randomBytes(16).toString("base64url") });
      await db.close();
      const reopened = await createDb(`file:${filename}`);
      expect((await reopened.get<{ count: number }>("SELECT count(*) AS count FROM users"))?.count).toBe(1);
      await reopened.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("stores and consumes purpose-scoped email verification tokens", async () => {
    const db = await createDb(":memory:");
    const userId = randomBytes(16).toString("base64url");
    await insertUser(db, { id: userId });
    const token = `evt-${randomBytes(24).toString("base64url")}`;
    await insertEmailVerification(db, {
      id: randomUUID(),
      userId,
      email: "person@example.com",
      purpose: "email_otp",
      tokenHash: sha256(token),
      expiresAt: Date.now() + 60_000,
    });
    const row = await findActiveEmailVerificationByTokenHash(db, sha256(token));
    expect(row?.email).toBe("person@example.com");
    expect(await consumeEmailVerification(db, row!.id)).toBe(true);
    expect(await findActiveEmailVerificationByTokenHash(db, sha256(token))).toBeUndefined();
    db.close();
  });

  it("prunes expired ceremonies, old operational rows, and orphan users", async () => {
    const db = await createDb(":memory:");
    const now = Date.now();
    const old = now - 2 * 24 * 60 * 60 * 1000;
    const userId = randomBytes(16).toString("base64url");
    const requestId = randomUUID();
    await insertUser(db, { id: userId, createdAt: old });
    await insertAuthRequest(db, {
      id: requestId,
      userId,
      kind: "register",
      challenge: randomBytes(32),
      origin: "http://localhost:4000",
      expiresAt: old,
      createdAt: old,
    });
    await insertAuditEvent(db, {
      id: randomUUID(),
      actor: "test",
      action: "old.event",
      createdAt: now - 100 * 24 * 60 * 60 * 1000,
    });
    const eightDaysAgo = now - 8 * 24 * 60 * 60 * 1000;
    await insertRegistrationInvite(db, {
      id: randomUUID(),
      tokenHash: randomBytes(32),
      expiresAt: eightDaysAgo,
      createdAt: eightDaysAgo,
    });
    const consumedInviteId = randomUUID();
    await insertRegistrationInvite(db, {
      id: consumedInviteId,
      tokenHash: randomBytes(32),
      expiresAt: now + 60_000,
      createdAt: eightDaysAgo,
    });
    await db.run(
      "UPDATE registration_invites SET consumed_at = ? WHERE id = ?",
      eightDaysAgo,
      consumedInviteId,
    );

    const report = await pruneExpired(db, now);
    expect(report.expiredAuthRequests).toBe(1);
    expect(report.authRequests).toBe(1);
    expect(report.registrationInvites).toBe(2);
    expect(report.orphanUsers).toBe(1);
    expect(report.auditEvents).toBe(1);
    expect(await getAuthRequest(db, requestId)).toBeUndefined();
    expect(await getUserById(db, userId)).toBeUndefined();
    db.close();
  });
});

describe("JWKS signing-key encryption", () => {
  const testEnv = (overrides: Record<string, unknown> = {}) =>
    envSchema.parse({
      NODE_ENV: "test",
      DATABASE_URL: ":memory:",
      APP_SUB_PEPPER: "pepper-before-pepper-before!",
      JWKS_ENCRYPTION_KEY: "jwks-encryption-key-with-length",
      ...overrides,
    });

  it("keeps the signing key readable when APP_SUB_PEPPER rotates", async () => {
    const db = await createDb(":memory:");
    const before = testEnv();
    const created = await ensureSigningKey(db, before.JWKS_ENCRYPTION_KEY);
    invalidateJwksCache(db);

    // The pepper derives pairwise subjects only; rotating it must not break
    // JWKS decryption because the KEK comes from JWKS_ENCRYPTION_KEY.
    const after = testEnv({ APP_SUB_PEPPER: "pepper-after-pepper-after!!" });
    const loaded = await loadSigningKey(db, after.JWKS_ENCRYPTION_KEY);
    expect(loaded?.kid).toBe(created.kid);
    invalidateJwksCache(db);
    const ensured = await ensureSigningKey(db, after.JWKS_ENCRYPTION_KEY);
    expect(ensured.kid).toBe(created.kid);
    await db.close();
  });
});

describe("email provider abstraction", () => {
  const message = {
    to: "person@example.com",
    subject: "Your sign-in code",
    text: "123456",
  };

  it("creates disabled and console providers", async () => {
    const disabled = createEmailProvider(envSchema.parse({ NODE_ENV: "test" }));
    expect(disabled).toBeInstanceOf(DisabledEmailProvider);
    await expect(disabled.sendOtp(message)).resolves.toBeUndefined();

    const consoleProvider = createEmailProvider(
      envSchema.parse({ NODE_ENV: "test", EMAIL_PROVIDER: "console", EMAIL_FROM: "auth@example.com" }),
    );
    expect(consoleProvider).toBeInstanceOf(ConsoleEmailProvider);
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await consoleProvider.sendOtp(message);
    expect(log).toHaveBeenCalledOnce();
    expect(String(log.mock.calls[0]?.[0])).toContain("otp");
  });

  it("posts webhook email payloads and surfaces non-2xx failures", async () => {
    const fetchMock = vi.fn(async () => new Response(null, { status: 202 }));
    vi.stubGlobal("fetch", fetchMock);
    const provider = createEmailProvider(
      envSchema.parse({
        NODE_ENV: "test",
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
        EMAIL_FROM: "auth@example.com",
      }),
    );
    expect(provider).toBeInstanceOf(WebhookEmailProvider);
    await provider.sendRecoveryNotice(message);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://mailer.example.com/hook");
    expect(JSON.parse(String(init.body))).toMatchObject({
      kind: "recovery_notice",
      message: { to: "person@example.com", from: "auth@example.com" },
    });

    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 500 })));
    await expect(provider.sendOtp(message)).rejects.toThrow("HTTP 500");
  });
});

describe("HTTP surface, documentation assets, metrics, and invariants", () => {
  it("serves health, discovery without hosted authorize, OpenAPI, llms, elements, and metrics", async () => {
    const h = await createTestHarness();
    expect((await h.app.request("http://test.local/healthz")).status).toBe(200);
    expect((await h.app.request("http://test.local/readyz")).status).toBe(200);

    const discoveryRes = await h.app.request("http://test.local/.well-known/openid-configuration");
    expect(discoveryRes.status).toBe(200);
    const discovery = await discoveryRes.json() as Record<string, unknown>;
    expect(discovery.authorization_endpoint).toBeUndefined();
    expect(discovery.inline_authorization_endpoint).toBe(
      "http://localhost:3000/v1/inline/auth/options",
    );
    expect(discovery.inline_credential_add_endpoint).toBe(
      "http://localhost:3000/v1/inline/credentials/add/options",
    );
    expect(discovery.registration_mode).toBe("open");
    expect(discovery.rp_id_mode).toBe("origin");
    expect(() => DiscoveryDocumentSchema.parse(discovery)).not.toThrow();
    expect(discovery.claims_supported).toEqual(expect.arrayContaining(["email", "email_verified", "roles", "groups"]));

    const openapi = await h.app.request("http://test.local/openapi.yaml");
    expect(openapi.status).toBe(200);
    const spec = await openapi.text();
    expect(spec).toContain("openapi: 3.1.0");
    expect(spec).toContain("/v1/inline/auth/options:");
    expect(spec).toContain("/v1/inline/credentials/add/options:");
    expect(spec).toContain("/v1/inline/email/login/start:");
    expect(spec).toContain("/v1/users/{sub}/credentials:");
    expect(spec).toContain("/v1/invites:");
    expect(spec).toContain("/v1/invites/{inviteId}:");
    expect(spec).toContain("/v1/roles:");
    expect(spec).toContain("/v1/groups/{name}/roles/{role}:");
    expect(spec).toContain("/v1/users:");
    expect(spec).toContain("/v1/audit:");
    expect(spec).toContain("/v1/stats:");
    expect(spec).toContain("/v1/users/resolve:");
    expect(spec).toContain("/v1/users/{sub}/roles/{name}:");
    expect(spec).toContain("invite_token:");
    expect(spec).toContain("registration_mode:");
    expect(spec).toContain("rp_id_mode:");
    expect(spec).not.toContain("/authorize:");

    const llms = await h.app.request("http://test.local/llms.txt");
    const llmsText = await llms.text();
    expect(llmsText).toContain("inline-first");
    expect(llmsText).toContain("REGISTRATION_MODE=open|invite|closed");
    const llmsFull = await h.app.request("http://test.local/llms-full.txt");
    expect(await llmsFull.text()).toContain("OpenAPI 3.1 Specification");

    const elements = await h.app.request("http://test.local/v1/elements.js");
    expect(elements.status).toBe(200);
    expect(elements.headers.get("access-control-allow-origin")).toBe("*");
    const elementsText = await elements.text();
    expect(elementsText).toContain("komisar-login");
    expect(elementsText).toContain("invite-token");

    const noMetricsAuth = await h.app.request("http://test.local/metrics");
    expect(noMetricsAuth.status).toBe(401);

    // RP client credentials no longer authorize the operator metrics surface.
    const rpBasic = `Basic ${Buffer.from("default:dev-client-secret-change-me").toString("base64")}`;
    const rpMetrics = await h.app.request("http://test.local/metrics", {
      headers: { authorization: rpBasic },
    });
    expect(rpMetrics.status).toBe(401);

    const metrics = await h.app.request("http://test.local/metrics", {
      headers: { authorization: `Bearer ${h.env.OPERATOR_TOKEN}` },
    });
    expect(metrics.status).toBe(200);
    const text = await metrics.text();
    expect(text).toContain("komisar_users_total");
    expect(text).toContain("komisar_db_up 1");
    expect(text).not.toContain("tenants");

    const badMetricsAuth = await h.app.request("http://test.local/metrics", {
      headers: { authorization: "Bearer wrong-operator-token" },
    });
    expect(badMetricsAuth.status).toBe(401);
  });

  it("enforces package boundary invariants and removed legacy SaaS directories", () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    const readDeps = (pkgJsonPath: string): string[] => {
      if (!existsSync(pkgJsonPath)) return [];
      const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      return [
        ...Object.keys(pkg.dependencies ?? {}),
        ...Object.keys(pkg.devDependencies ?? {}),
      ].filter((dep) => dep.startsWith("@komisar/"));
    };

    for (const dir of readdirSync(path.join(repoRoot, "packages"))) {
      expect(readDeps(path.join(repoRoot, "packages", dir, "package.json"))).toEqual([]);
    }
    for (const dir of readdirSync(path.join(repoRoot, "sdks"))) {
      for (const dep of readDeps(path.join(repoRoot, "sdks", dir, "package.json"))) {
        expect(dep).toBe("@komisar/contracts");
      }
    }
    const allowed = new Set(
      readdirSync(path.join(repoRoot, "packages")).map((dir) => `@komisar/${dir}`),
    );
    for (const dir of readdirSync(path.join(repoRoot, "apps"))) {
      for (const dep of readDeps(path.join(repoRoot, "apps", dir, "package.json"))) {
        expect(allowed.has(dep)).toBe(true);
      }
    }

    for (const removed of [
      "apps/console",
      "apps/worker",
      "apps/authenticator",
      "packages/push",
      "infra/db",
      "infra/k8s",
    ]) {
      expect(existsSync(path.join(repoRoot, removed))).toBe(false);
    }
    expect(existsSync(path.join(repoRoot, "LICENSE"))).toBe(true);
  });

  it("bounds in-memory rate limiter cardinality and isolates account buckets from IP churn", async () => {
    const limiter = createMemoryRateLimiter({ maxEntries: 5 });
    expect(await limiter.check("acct:user-lockout", 2, 60)).toBe(1);
    for (let i = 0; i < 20; i++) {
      expect(await limiter.check(`key-${i}`, 2, 60)).toBe(1);
    }
    expect(await limiter.check("key-19", 2, 60)).toBe(0);
    expect(await limiter.check("key-19", 2, 60)).toBe(-1);
    // Account bucket was not evicted by IP bucket churn.
    expect(await limiter.check("acct:user-lockout", 2, 60)).toBe(0);
    expect(await limiter.check("acct:user-lockout", 2, 60)).toBe(-1);
  });

  it("trusts only the configured CLIENT_IP_HEADER and falls back to the socket peer", () => {
    const headers: Record<string, string> = {
      "cf-connecting-ip": "198.51.100.99",
      "x-real-ip": "203.0.113.5",
      "x-forwarded-for": "203.0.113.6",
    };
    const fakeCtx = {
      req: { header: (name: string) => headers[name.toLowerCase()] },
      env: { incoming: { socket: { remoteAddress: "10.0.0.12" } } },
    };
    // No configured header: every client-supplied forwarded header is ignored.
    expect(reqMeta(fakeCtx, {}).ip).toBe("10.0.0.12");
    // cf-connecting-ip configured: only that header is read, not x-real-ip.
    expect(reqMeta(fakeCtx, { CLIENT_IP_HEADER: "cf-connecting-ip" }).ip).toBe("198.51.100.99");
    // x-real-ip configured: cf-connecting-ip is ignored even when present.
    expect(reqMeta(fakeCtx, { CLIENT_IP_HEADER: "x-real-ip" }).ip).toBe("203.0.113.5");
    // Configured header absent or invalid: fall back to the connection address.
    expect(reqMeta(fakeCtx, { CLIENT_IP_HEADER: "true-client-ip" }).ip).toBe("10.0.0.12");
    const spoofedListCtx = {
      req: { header: (name: string) => (name === "x-real-ip" ? "1.2.3.4, 5.6.7.8" : undefined) },
      env: { incoming: { socket: { remoteAddress: "10.0.0.12" } } },
    };
    expect(reqMeta(spoofedListCtx, { CLIENT_IP_HEADER: "x-real-ip" }).ip).toBe("10.0.0.12");
  });
});
