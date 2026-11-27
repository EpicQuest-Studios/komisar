import { describe, expect, it } from "vitest";
import { envSchema, parsePowProtect, powProtectsGroup } from "../src/index.js";

const base = {
  NODE_ENV: "test",
  DATABASE_URL: ":memory:",
  API_ORIGIN: "http://localhost:3000",
  ALLOWED_ORIGINS: "http://localhost:3000",
  CLIENT_SECRET: "test-client-secret",
  APP_SUB_PEPPER: "test-pepper-test-pepper-test-pepper",
};

describe("authentication foundation environment configuration", () => {
  it("defaults password and email authentication to disabled", () => {
    const env = envSchema.parse(base);
    expect(env.PASSWORD_AUTH_ENABLED).toBe(false);
    expect(env.EMAIL_AUTH_ENABLED).toBe(false);
    expect(env.CLIENT_IP_HEADER).toBeUndefined();
    expect(env.DB_SCHEMA).toBe("public");
    expect(env.PASSWORD_MIN_LENGTH).toBe(12);
    expect(env.EMAIL_VERIFICATION_TTL_SECONDS).toBe(900);
  });

  it("defaults RP_ID_MODE to origin and accepts configured parent-domain mode", () => {
    expect(envSchema.parse(base).RP_ID_MODE).toBe("origin");
    expect(envSchema.parse({ ...base, RP_ID_MODE: "configured" }).RP_ID_MODE).toBe("configured");
    expect(envSchema.safeParse({ ...base, RP_ID_MODE: "parent" }).success).toBe(false);
  });

  it.each([
    ["false", false],
    ["0", false],
    ["no", false],
    ["off", false],
    ["true", true],
    ["1", true],
    ["yes", true],
    ["on", true],
  ])("parses boolean-like string %s without truthiness confusion", (input, expected) => {
    expect(envSchema.parse({ ...base, PASSWORD_AUTH_ENABLED: input }).PASSWORD_AUTH_ENABLED).toBe(expected);
  });

  it("accepts actual booleans and validates numeric bounds", () => {
    expect(envSchema.parse({ ...base, PASSWORD_AUTH_ENABLED: true }).PASSWORD_AUTH_ENABLED).toBe(true);
    expect(envSchema.safeParse({ ...base, PASSWORD_MIN_LENGTH: 7 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, PASSWORD_MIN_LENGTH: 129 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, EMAIL_VERIFICATION_TTL_SECONDS: 59 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, EMAIL_VERIFICATION_TTL_SECONDS: 86400 }).success).toBe(true);
  });

  it("requires EMAIL_PROVIDER=webhook for email auth in production but allows other providers elsewhere", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
      EMAIL_AUTH_ENABLED: "true",
    };
    // Both non-delivering providers are rejected in production.
    for (const provider of ["disabled", "console"]) {
      const parsed = envSchema.safeParse({ ...prod, EMAIL_PROVIDER: provider });
      expect(parsed.success).toBe(false);
      if (!parsed.success) {
        const paths = parsed.error.issues.map((issue) => issue.path.join("."));
        expect(paths).toContain("EMAIL_PROVIDER");
      }
    }
    // The webhook provider satisfies the rule (with its required URL).
    expect(
      envSchema.safeParse({
        ...prod,
        EMAIL_PROVIDER: "webhook",
        EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
      }).success,
    ).toBe(true);
    // Outside production any provider is accepted.
    for (const provider of ["disabled", "console", "webhook"]) {
      const parsed = envSchema.safeParse({
        ...base,
        EMAIL_AUTH_ENABLED: "true",
        EMAIL_PROVIDER: provider,
        ...(provider === "webhook"
          ? { EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook" }
          : {}),
      });
      expect(parsed.success).toBe(true);
    }
    expect(envSchema.parse({
      ...base,
      EMAIL_AUTH_ENABLED: "true",
      EMAIL_PROVIDER: "disabled",
    }).EMAIL_AUTH_ENABLED).toBe(true);

    const shortProdSecrets = envSchema.safeParse({
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "short-secret",
      APP_SUB_PEPPER: "short-pepper-16c",
    });
    expect(shortProdSecrets.success).toBe(false);
  });

  it("requires webhook URLs to use https in production and tolerates http elsewhere", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    for (const [key, extra] of [
      ["EMAIL_WEBHOOK_URL", { EMAIL_PROVIDER: "webhook" }],
      ["EVENT_WEBHOOK_URL", { EVENT_WEBHOOK_SECRET: "production-webhook-secret!" }],
    ] as const) {
      const insecure = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "http://hooks.internal.example/hook",
      });
      expect(insecure.success).toBe(false);
      if (!insecure.success) {
        const paths = insecure.error.issues.map((issue) => issue.path.join("."));
        expect(paths).toContain(key);
      }
      // Even loopback http is rejected once NODE_ENV=production.
      const loopback = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "http://localhost:8080/hook",
      });
      expect(loopback.success).toBe(false);
      const secure = envSchema.safeParse({
        ...prod,
        ...extra,
        [key]: "https://ops.example.com/hook",
      });
      expect(secure.success).toBe(true);
      // Non-production deployments may use plain http, e.g. localhost testing.
      for (const url of ["http://localhost:8080/hook", "http://127.0.0.1:4318/hook"]) {
        expect(
          envSchema.safeParse({ ...base, ...extra, [key]: url }).success,
        ).toBe(true);
      }
    }
  });

  it("rejects default and short OPERATOR_TOKEN in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
      OPERATOR_TOKEN: "production-operator-token!!",
    };
    expect(envSchema.safeParse(prod).success).toBe(true);
    const defaulted = envSchema.safeParse({ ...prod, OPERATOR_TOKEN: undefined });
    expect(defaulted.success).toBe(false);
    if (!defaulted.success) {
      const paths = defaulted.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("OPERATOR_TOKEN");
    }
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: "dev-operator-token-change-me!!" }).success,
    ).toBe(false);
    expect(
      envSchema.safeParse({ ...prod, OPERATOR_TOKEN: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.parse({ ...base, OPERATOR_TOKEN: "sixteen-chars-here" }).OPERATOR_TOKEN,
    ).toBe("sixteen-chars-here");
    expect(envSchema.parse(base).OPERATOR_TOKEN).toBe("dev-operator-token-change-me!!");
  });

  it("rejects default and short JWKS_ENCRYPTION_KEY in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
    };
    // Omitting the key falls back to the development default, which production
    // validation must reject like the other development secrets.
    const defaulted = envSchema.safeParse(prod);
    expect(defaulted.success).toBe(false);
    if (!defaulted.success) {
      const paths = defaulted.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("JWKS_ENCRYPTION_KEY");
    }
    expect(
      envSchema.safeParse({
        ...prod,
        JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
      }).success,
    ).toBe(false);
    // Between the 16-character schema minimum and the 24-character production
    // floor is rejected only in production.
    expect(
      envSchema.safeParse({ ...prod, JWKS_ENCRYPTION_KEY: "sixteen-chars-here" }).success,
    ).toBe(false);
    expect(
      envSchema.parse({ ...base, JWKS_ENCRYPTION_KEY: "sixteen-chars-here" })
        .JWKS_ENCRYPTION_KEY,
    ).toBe("sixteen-chars-here");
  });

  it("defaults JWKS_ENCRYPTION_KEY to the development value", () => {
    const env = envSchema.parse(base);
    expect(env.JWKS_ENCRYPTION_KEY).toBe("dev-jwks-key-change-me-32-bytes-min!!");
    expect(envSchema.safeParse({ ...base, JWKS_ENCRYPTION_KEY: "short" }).success).toBe(false);
  });

  it("defaults proof-of-work protection to disabled with all flow groups configured", () => {
    const env = envSchema.parse(base);
    expect(env.POW_ENABLED).toBe(false);
    expect(env.POW_DIFFICULTY).toBe(18);
    expect(env.POW_CHALLENGE_TTL_SECONDS).toBe(300);
    expect(env.POW_PROTECT).toBe("login,register,recovery,password,email");
  });

  it("validates POW difficulty, challenge TTL, and protect-list bounds", () => {
    expect(envSchema.safeParse({ ...base, POW_DIFFICULTY: 7 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_DIFFICULTY: 29 }).success).toBe(false);
    expect(envSchema.parse({ ...base, POW_DIFFICULTY: 20 }).POW_DIFFICULTY).toBe(20);
    expect(envSchema.safeParse({ ...base, POW_CHALLENGE_TTL_SECONDS: 59 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_CHALLENGE_TTL_SECONDS: 3601 }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_PROTECT: "login,bogus" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, POW_PROTECT: ", ," }).success).toBe(false);
  });

  it("parses POW_PROTECT flow groups case-insensitively without duplicates", () => {
    expect(parsePowProtect("Login, EMAIL,login")).toEqual(["login", "email"]);
    expect(() => parsePowProtect("login,nope")).toThrow(/unknown POW_PROTECT flow group/);
  });

  it("powProtectsGroup respects the master toggle and configured flow groups", () => {
    const env = envSchema.parse({ ...base, POW_ENABLED: "true", POW_PROTECT: "login,email" });
    expect(powProtectsGroup(env, "login")).toBe(true);
    expect(powProtectsGroup(env, "email")).toBe(true);
    expect(powProtectsGroup(env, "register")).toBe(false);
    expect(powProtectsGroup(env, "recovery")).toBe(false);
    expect(powProtectsGroup(env, "password")).toBe(false);
    expect(powProtectsGroup(envSchema.parse(base), "login")).toBe(false);
  });
it("accepts a valid CLIENT_IP_HEADER and treats empty as unset", () => {
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "cf-connecting-ip" }).CLIENT_IP_HEADER).toBe("cf-connecting-ip");
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "x-real-ip" }).CLIENT_IP_HEADER).toBe("x-real-ip");
    expect(envSchema.parse({ ...base, CLIENT_IP_HEADER: "" }).CLIENT_IP_HEADER).toBeUndefined();
    expect(envSchema.safeParse({ ...base, CLIENT_IP_HEADER: "x weird header" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, CLIENT_IP_HEADER: `x-${"a".repeat(64)}` }).success).toBe(false);
  });

  it("rejects the removed TRUST_PROXY setting with a migration hint", () => {
    const parsed = envSchema.safeParse({ ...base, TRUST_PROXY: "true" });
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      const issue = parsed.error.issues.find((i) => i.path.join(".") === "TRUST_PROXY");
      expect(issue?.message).toContain("CLIENT_IP_HEADER");
    }
  });

  it("requires EVENT_WEBHOOK_SECRET when EVENT_WEBHOOK_URL is set", () => {
    const missingSecret = envSchema.safeParse({
      ...base,
      EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/komisar",
    });
    expect(missingSecret.success).toBe(false);
    if (!missingSecret.success) {
      const paths = missingSecret.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("EVENT_WEBHOOK_SECRET");
    }
    // Secret alone, URL+secret together, and neither are all valid.
    expect(envSchema.parse(base).EVENT_WEBHOOK_URL).toBeUndefined();
    expect(envSchema.parse(base).EVENT_WEBHOOK_SECRET).toBeUndefined();
    expect(
      envSchema.parse({ ...base, EVENT_WEBHOOK_SECRET: "sixteen-chars-here" })
        .EVENT_WEBHOOK_SECRET,
    ).toBe("sixteen-chars-here");
    const paired = envSchema.parse({
      ...base,
      EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/komisar",
      EVENT_WEBHOOK_SECRET: "sixteen-chars-here",
    });
    expect(paired.EVENT_WEBHOOK_URL).toBe("https://ops.example.com/hooks/komisar");
    expect(paired.EVENT_WEBHOOK_SECRET).toBe("sixteen-chars-here");
    // Below the 16-character schema floor or a non-URL endpoint is rejected.
    expect(envSchema.safeParse({ ...base, EVENT_WEBHOOK_SECRET: "short" }).success).toBe(false);
    expect(
      envSchema.safeParse({
        ...base,
        EVENT_WEBHOOK_URL: "not-a-url",
        EVENT_WEBHOOK_SECRET: "sixteen-chars-here",
      }).success,
    ).toBe(false);
  });

  it("requires a longer EVENT_WEBHOOK_SECRET in production", () => {
    const prod = {
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    };
    // Between the 16-character schema minimum and the 24-character production
    // floor is accepted outside production and rejected inside it.
    const shortSecret = envSchema.safeParse({ ...prod, EVENT_WEBHOOK_SECRET: "sixteen-chars-here" });
    expect(shortSecret.success).toBe(false);
    if (!shortSecret.success) {
      const paths = shortSecret.error.issues.map((issue) => issue.path.join("."));
      expect(paths).toContain("EVENT_WEBHOOK_SECRET");
    }
    expect(
      envSchema.safeParse({
        ...prod,
        EVENT_WEBHOOK_URL: "https://ops.example.com/hooks/komisar",
        EVENT_WEBHOOK_SECRET: "production-webhook-secret!",
      }).success,
    ).toBe(true);
    // URL without the secret keeps failing in production too.
    expect(
      envSchema.safeParse({ ...prod, EVENT_WEBHOOK_URL: "https://ops.example.com/hooks" }).success,
    ).toBe(false);
  });

  it("validates DB_SCHEMA as a lowercase PostgreSQL identifier", () => {
    expect(envSchema.parse({ ...base, DB_SCHEMA: "komisar" }).DB_SCHEMA).toBe("komisar");
    expect(envSchema.parse({ ...base, DB_SCHEMA: "app_schema_2" }).DB_SCHEMA).toBe("app_schema_2");
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "Public" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "2bad" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "has-dash" }).success).toBe(false);
    expect(envSchema.safeParse({ ...base, DB_SCHEMA: "x".repeat(64) }).success).toBe(false);
  });
});
