import { createHash, randomBytes } from "node:crypto";
import { envSchema, type Env } from "@komisar/config";
import { createDb, type Db } from "@komisar/db";
import { buildApp } from "../src/app.js";
import { ensureSigningKey } from "../src/lib/jwks.js";

export interface TestHarness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
}

export async function createTestHarness(
  overrides: Partial<Record<keyof Env, unknown>> = {},
): Promise<TestHarness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000,http://localhost:5173",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    OPERATOR_TOKEN: "dev-operator-token-change-me!!",
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    CLIENT_IP_HEADER: "x-real-ip",
    ...overrides,
  });
  const db = await createDb(env.DATABASE_URL);
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY, env.JWKS_ENCRYPTION_KEY_PREVIOUS);
  const app = buildApp({ env, db }, { rateLimiter: false });
  return { app, db, env };
}

/** `Authorization: Bearer <OPERATOR_TOKEN>` header value for operator endpoints. */
export function operatorAuth(h: TestHarness): string {
  return `Bearer ${h.env.OPERATOR_TOKEN}`;
}

export function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export function jsonRequest(
  app: TestHarness["app"],
  path: string,
  body: unknown,
  init: { method?: string; origin?: string; headers?: Record<string, string> } = {},
) {
  return app.request(`http://test.local${path}`, {
    method: init.method ?? "POST",
    headers: {
      "content-type": "application/json",
      ...(init.origin ? { origin: init.origin } : {}),
      ...init.headers,
    },
    body: JSON.stringify(body),
  });
}
