import { z } from "zod";
import { normalizeOrigin, type NormalizedOrigin } from "./domain-verify.js";

export const DEFAULT_CLIENT_SECRET = "dev-client-secret-change-me";
export const DEFAULT_OPERATOR_TOKEN = "dev-operator-token-change-me!!";
export const DEFAULT_APP_SUB_PEPPER = "dev-only-change-me-32-bytes-minimum!!";
export const DEFAULT_JWKS_ENCRYPTION_KEY = "dev-jwks-key-change-me-32-bytes-min!!";
export const DEFAULT_ALLOWED_ORIGINS =
  "http://localhost:3000,http://localhost:4000,http://localhost:5173";

/** Abuse-protection flow groups that can independently require proof-of-work. */
export const POW_FLOW_GROUPS = ["login", "register", "recovery", "password", "email"] as const;
export type PowFlowGroup = (typeof POW_FLOW_GROUPS)[number];

/** Parse a comma-separated POW_PROTECT list into validated flow groups. */
export function parsePowProtect(raw: string): PowFlowGroup[] {
  const seen = new Set<PowFlowGroup>();
  const out: PowFlowGroup[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim().toLowerCase();
    if (!value) continue;
    if (!(POW_FLOW_GROUPS as readonly string[]).includes(value)) {
      throw new Error(`unknown POW_PROTECT flow group: ${value}`);
    }
    if (!seen.has(value as PowFlowGroup)) {
      seen.add(value as PowFlowGroup);
      out.push(value as PowFlowGroup);
    }
  }
  return out;
}

/** Return true when proof-of-work is enabled for the given flow group. */
export function powProtectsGroup(
  env: Pick<Env, "POW_ENABLED" | "POW_PROTECT">,
  group: PowFlowGroup,
): boolean {
  if (!env.POW_ENABLED) return false;
  try {
    return parsePowProtect(env.POW_PROTECT).includes(group);
  } catch {
    return false;
  }
}

/**
 * Parse a comma-separated origin allowlist into canonical normalized origins.
 * Only http/https origins are valid for browser WebAuthn ceremonies.
 */
export function parseAllowedOrigins(raw: string): NormalizedOrigin[] {
  const seen = new Set<string>();
  const out: NormalizedOrigin[] = [];
  for (const part of raw.split(",")) {
    const value = part.trim();
    if (!value) continue;
    const normalized = normalizeOrigin(value);
    if (normalized.protocol !== "http:" && normalized.protocol !== "https:") {
      throw new Error(`allowed origin must use http or https: ${value}`);
    }
    if (!seen.has(normalized.origin)) {
      seen.add(normalized.origin);
      out.push(normalized);
    }
  }
  return out;
}

const envBoolean = (defaultValue: boolean) =>
  z.preprocess(
    (value) => {
      if (typeof value === "boolean") return value;
      if (typeof value === "string") {
        const normalized = value.trim().toLowerCase();
        if (["true", "1", "yes", "on"].includes(normalized)) return true;
        if (["false", "0", "no", "off"].includes(normalized)) return false;
      }
      return value;
    },
    z.boolean(),
  ).default(defaultValue);

export const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().positive().default(3000),
    CLIENT_IP_HEADER: z.preprocess(
      (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
      z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z0-9-]+$/, "CLIENT_IP_HEADER must be a valid HTTP header name")
        .optional(),
    ),
    // Legacy setting detection: TRUST_PROXY was removed in favor of CLIENT_IP_HEADER.
    TRUST_PROXY: z.string().optional(),
    DB_SCHEMA: z
      .string()
      .min(1)
      .max(63)
      .regex(/^[a-z_][a-z0-9_]*$/, "DB_SCHEMA must be a lowercase PostgreSQL identifier")
      .default("public"),
    DATABASE_URL: z.string().min(1).default("./data/komisar.db"),
    DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),

    RP_ID: z.string().min(1).default("localhost"),
    RP_ID_MODE: z.enum(["origin", "configured"]).default("origin"),
    RP_NAME: z.string().min(1).default("Komisar"),
    API_ORIGIN: z.url().default("http://localhost:3000"),
    ALLOWED_ORIGINS: z.string().min(1).default(DEFAULT_ALLOWED_ORIGINS),
    REGISTRATION_MODE: z.enum(["open", "invite", "closed"]).default("open"),
    PASSWORD_AUTH_ENABLED: envBoolean(false),
    EMAIL_AUTH_ENABLED: envBoolean(false),
    PASSWORD_MIN_LENGTH: z.coerce.number().int().min(8).max(128).default(12),
    EMAIL_VERIFICATION_TTL_SECONDS: z.coerce.number().int().min(60).max(86_400).default(900),

    POW_ENABLED: envBoolean(false),
    POW_DIFFICULTY: z.coerce.number().int().min(8).max(28).default(18),
    POW_CHALLENGE_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(300),
    POW_PROTECT: z.string().min(1).default("login,register,recovery,password,email"),

    CLIENT_ID: z.string().min(1).default("default"),
    CLIENT_SECRET: z.string().min(8).default(DEFAULT_CLIENT_SECRET),
    OPERATOR_TOKEN: z.string().min(16).default(DEFAULT_OPERATOR_TOKEN),
    APP_SUB_PEPPER: z.string().min(16).default(DEFAULT_APP_SUB_PEPPER),
    JWKS_ENCRYPTION_KEY: z.string().min(16).default(DEFAULT_JWKS_ENCRYPTION_KEY),

    EMAIL_PROVIDER: z.enum(["disabled", "console", "webhook"]).default("disabled"),
    EMAIL_FROM: z.string().optional(),
    EMAIL_WEBHOOK_URL: z.url().optional(),

    EVENT_WEBHOOK_URL: z.url().optional(),
    EVENT_WEBHOOK_SECRET: z.string().min(16).optional(),

    LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
    KOMISAR_OTEL: z
      .preprocess(
        (value) => (typeof value === "string" ? value.trim().toLowerCase() : value),
        z.enum(["disabled", "enabled"]),
      )
      .default("disabled"),
  })
  .superRefine((val, ctx) => {
    if (val.TRUST_PROXY !== undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["TRUST_PROXY"],
        message:
          "TRUST_PROXY is no longer supported; set CLIENT_IP_HEADER to the single header your proxy overwrites (for example x-real-ip or cf-connecting-ip) — every other forwarded header is ignored",
      });
    }
    const postgresUrl = /^postgres(?:ql)?:\/\//i.test(val.DATABASE_URL);
    const otherUrlScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(val.DATABASE_URL);
    if (!postgresUrl && otherUrlScheme) {
      ctx.addIssue({
        code: "custom",
        path: ["DATABASE_URL"],
        message: "DATABASE_URL must be a SQLite path, file: URI, :memory:, postgres:// URL, or postgresql:// URL",
      });
    }

    try {
      if (parseAllowedOrigins(val.ALLOWED_ORIGINS).length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["ALLOWED_ORIGINS"],
          message: "ALLOWED_ORIGINS must contain at least one valid origin",
        });
      }
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["ALLOWED_ORIGINS"],
        message: err instanceof Error ? err.message : "invalid ALLOWED_ORIGINS",
      });
    }

    try {
      if (parsePowProtect(val.POW_PROTECT).length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["POW_PROTECT"],
          message: "POW_PROTECT must name at least one flow group",
        });
      }
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        path: ["POW_PROTECT"],
        message: err instanceof Error ? err.message : "invalid POW_PROTECT",
      });
    }

    if (val.EMAIL_PROVIDER === "webhook" && !val.EMAIL_WEBHOOK_URL) {
      ctx.addIssue({
        code: "custom",
        path: ["EMAIL_WEBHOOK_URL"],
        message: "EMAIL_WEBHOOK_URL is required when EMAIL_PROVIDER=webhook",
      });
    }

    if (val.EVENT_WEBHOOK_URL && !val.EVENT_WEBHOOK_SECRET) {
      ctx.addIssue({
        code: "custom",
        path: ["EVENT_WEBHOOK_SECRET"],
        message: "EVENT_WEBHOOK_SECRET is required when EVENT_WEBHOOK_URL is set",
      });
    }

    if (val.NODE_ENV === "production") {
      if (val.EMAIL_AUTH_ENABLED && val.EMAIL_PROVIDER !== "webhook") {
        ctx.addIssue({
          code: "custom",
          path: ["EMAIL_PROVIDER"],
          message:
            "EMAIL_PROVIDER must be webhook when EMAIL_AUTH_ENABLED=true in production (disabled delivers nothing and console redacts OTPs/tokens)",
        });
      }
      for (const [path, value] of [
        ["EMAIL_WEBHOOK_URL", val.EMAIL_WEBHOOK_URL],
        ["EVENT_WEBHOOK_URL", val.EVENT_WEBHOOK_URL],
      ] as const) {
        try {
          if (value !== undefined && new URL(value).protocol !== "https:") {
            ctx.addIssue({
              code: "custom",
              path: [path],
              message: `${path} must use https in production`,
            });
          }
        } catch {
          // Unparseable URLs are already rejected by the z.url() schema check.
        }
      }
      if (val.CLIENT_SECRET === DEFAULT_CLIENT_SECRET || val.CLIENT_SECRET.length < 16) {
        ctx.addIssue({
          code: "custom",
          path: ["CLIENT_SECRET"],
          message: "CLIENT_SECRET must be changed from the development default and be at least 16 characters in production",
        });
      }
      if (val.OPERATOR_TOKEN === DEFAULT_OPERATOR_TOKEN || val.OPERATOR_TOKEN.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["OPERATOR_TOKEN"],
          message: "OPERATOR_TOKEN must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (val.APP_SUB_PEPPER === DEFAULT_APP_SUB_PEPPER || val.APP_SUB_PEPPER.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["APP_SUB_PEPPER"],
          message: "APP_SUB_PEPPER must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (
        val.JWKS_ENCRYPTION_KEY === DEFAULT_JWKS_ENCRYPTION_KEY ||
        val.JWKS_ENCRYPTION_KEY.length < 24
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["JWKS_ENCRYPTION_KEY"],
          message: "JWKS_ENCRYPTION_KEY must be changed from the development default and be at least 24 characters in production",
        });
      }
      if (val.EVENT_WEBHOOK_SECRET && val.EVENT_WEBHOOK_SECRET.length < 24) {
        ctx.addIssue({
          code: "custom",
          path: ["EVENT_WEBHOOK_SECRET"],
          message: "EVENT_WEBHOOK_SECRET must be at least 24 characters in production",
        });
      }
    }
  });

export type Env = z.infer<typeof envSchema>;

/** Return true when `originUrl`'s canonical origin is exactly allowlisted. */
export function isOriginAllowed(
  env: Pick<Env, "ALLOWED_ORIGINS">,
  originUrl: string,
): boolean {
  try {
    const candidate = normalizeOrigin(originUrl).origin;
    return parseAllowedOrigins(env.ALLOWED_ORIGINS).some((o) => o.origin === candidate);
  } catch {
    return false;
  }
}

export function loadEnv(overrides: Partial<Record<keyof Env, unknown>> = {}): Env {
  const parsed = envSchema.safeParse({ ...process.env, ...overrides });
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `  ${i.path.join(".")}: ${i.message}`)
      .join("\n");
    throw new Error(`Invalid environment:\n${issues}`);
  }
  return parsed.data;
}
