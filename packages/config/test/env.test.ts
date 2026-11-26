import { describe, expect, it } from "vitest";
import { envSchema } from "../src/index.js";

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
    expect(env.TRUST_PROXY).toBe(false);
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

  it("rejects email auth with a disabled provider in production but allows it in development", () => {
    const production = envSchema.safeParse({
      ...base,
      NODE_ENV: "production",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      EMAIL_AUTH_ENABLED: "true",
      EMAIL_PROVIDER: "disabled",
    });
    expect(production.success).toBe(false);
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
});
