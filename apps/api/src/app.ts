import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { logger } from "hono/logger";
import { requestId } from "hono/request-id";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { Env } from "@komisar/config";
import { InvalidCursorError, InvalidQueryError, type Db } from "@komisar/db";
import {
  createMemoryRateLimiter,
  createPostgresRateLimiter,
  type RateLimiter,
} from "@komisar/ratelimit";
import { healthRoutes } from "./routes/health.js";
import { accountRoutes } from "./routes/account.js";
import { inlineRoutes } from "./routes/inline.js";
import { inviteRoutes } from "./routes/invites.js";
import { tokenRoutes } from "./routes/token.js";
import { emailRoutes } from "./routes/email.js";
import { passwordRoutes } from "./routes/password.js";
import { powRoutes } from "./routes/pow.js";
import { rbacRoutes } from "./routes/rbac.js";
import { adminRoutes } from "./routes/admin.js";
import { metricsMiddleware, renderPrometheusMetrics } from "./lib/metrics.js";
import { createEmailProvider, type EmailProvider } from "./lib/email.js";
import { reqMeta } from "./lib/audit.js";
import { authenticateOperator } from "./lib/operator-auth.js";

export interface AppDeps {
  env: Env;
  db: Db;
  email?: EmailProvider | undefined;
  rateLimiter?: RateLimiter | null | undefined;
  /** Returns true when the process has received SIGTERM/SIGINT and is draining. */
  isDraining?: () => boolean;
}

const LLMS_TXT = `# Komisar — open-source single-tenant API-first authentication service
> Out-of-the-box passkey authentication with optional username/email/password and passwordless verified-email OTP login, combined accounts, RBAC roles/groups, operator inventory/audit/stats, and an OIDC-shaped token/JWKS surface. SQLite is the zero-config single-node default; PostgreSQL enables horizontally scaled multi-pod deployments with shared state, coordinated JWKS bootstrap/janitor work, and shared rate limiting. Browser ceremonies run inline on the relying-party origin; the backend exchanges a one-time authorization code for a short-lived ES256 id_token verified against public JWKS.

## Deployment modes
- SQLite (default): one stateful pod, embedded database file, in-process rate limiting.
- PostgreSQL: multiple stateless pods/replicas, shared UNLOGGED rate-limit counters,
  advisory-lock-protected schema/JWKS bootstrap, and single-winner janitor sweeps.
- Configure with DATABASE_URL plus DB_POOL_MAX for PostgreSQL pool sizing.

## Discovery
- OpenID Configuration: /.well-known/openid-configuration
- JWKS Public Keys: /.well-known/jwks.json
- OpenAPI 3.1 Spec: /openapi.yaml
- Browser Element: /v1/elements.js
- Health: /healthz and /readyz
- Prometheus Metrics: /metrics

## Frontend integration (inline-first)
\`\`\`html
<script type="module" src="http://localhost:3000/v1/elements.js"></script>
<komisar-login
  api-url="http://localhost:3000"
  client-id="default"
  redirect-uri="http://localhost:4000/callback">
</komisar-login>
\`\`\`

Inline mode is intrinsic. There is no hosted /authorize redirect page and no
broker cookie ceremony. With RP_ID_MODE=origin (the default), the WebAuthn prompt
runs on the relying-party origin (\`rpId = redirect_uri hostname\`). With
RP_ID_MODE=configured, RP_ID is validated as the exact host or a parent domain
of that host while ALLOWED_ORIGINS remains an exact-origin allowlist. Intercept
the cancelable \`komisar-success\`
event to receive \`{ code, codeVerifier, state, nonce, recoveryCodes }\` in-page,
or allow the default navigation to \`redirect_uri?code=…&state=…\`.

Headless SDK exports: \`signInInline\`, \`registerInline\`, \`recoverInline\`,
\`addCredentialInline\`, \`consumePending\`, plus the self-service account
helpers \`getAccountCredentials\`, \`revokeAccountCredential\`,
\`rotateRecoveryCodes\`, and \`deleteAccount\` (each takes \`{ apiUrl,
idToken }\`). \`addCredentialInline\` runs the passkey-gated two-phase ceremony
at /v1/inline/credentials/add/* so a signed-in user can enroll additional
passkeys (phone + laptop) on the same sub.

Recovery revokes all prior credentials by default (revoke_existing=true at the
recover/options step). Users self-manage their own account with a bearer
id_token (Authorization: Bearer <id_token>) at /v1/inline/account/*: GET
credentials inventory, DELETE credentials/:credentialId, POST
recovery-codes/rotate (ten fresh pkr-… codes shown once), and DELETE
/v1/inline/account for GDPR self-erasure; the mutating endpoints require a
fresh auth_time (≤900s, else 403 reauth_required). Operator-token-authenticated
server-to-server management
(Authorization: Bearer <OPERATOR_TOKEN>): GET /v1/users/:sub (descriptor:
status, hasPassword, passkeyCount, createdAt), GET
/v1/users/:sub/credentials (safe metadata incl. deviceName, createdAt,
lastUsedAt), DELETE /v1/users/:sub/credentials/:credentialId (409
last_credential protects the final sign-in method), DELETE /v1/users/:sub for erasure.
Erasure cascades credentials, recovery codes, email verifications, and RBAC
rows; auth_requests.user_id and registration_invites.consumed_by_user_id
become NULL, a user.erased audit event is committed in the same transaction,
and prior audit_events rows are intentionally retained (purged after 90 days
by the janitor). EVENT_WEBHOOK_URL+SECRET enable signed security-event
webhooks (X-Komisar-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>");
KOMISAR_OTEL=enabled exports metrics over OTLP/HTTP.
RBAC management uses /v1/roles, /v1/groups, and /v1/users/:sub/roles|groups.
Groups inherit roles through /v1/groups/:name/roles/:role; user effective roles
are the deduplicated union of direct and inherited roles. GET /v1/users/resolve
maps a pairwise sub, username, or verified email (never unverified email) to
safe metadata. Management inventory uses keyset pagination on GET /v1/users,
/v1/roles, /v1/groups, /v1/invites, and /v1/audit: pass limit plus the returned
nextCursor with unchanged filters; sort fields are allowlisted and invalid
cursors/query parameters return 400. GET /v1/users returns pairwise safe
descriptors with hasPassword/passkeyCount but never password hashes; GET
/v1/stats returns JSON table counts. The komisarctl CLI in apps/cli drives the
same HTTP surface (users get/list/resolve/credentials/revoke-credential/
set-password/verify-email/erase, roles/groups/invites/audit listing, invite
mint/revoke, account self-service via id_token, and metrics).

REGISTRATION_MODE=open|invite|closed gates only new-user registration; sign-in,
recovery, and passkey-gated credential-add remain available in every mode. In
invite mode operators mint single-use pki_… tokens with POST /v1/invites
(Authorization: Bearer <OPERATOR_TOKEN>; optional
expires_in_seconds and label; raw token returned once), inspects metadata with
GET /v1/invites, and revokes unused tokens with DELETE /v1/invites/:inviteId.
Browser registration passes invite_token (or inviteToken in the headless SDK);
the <komisar-login invite-token="pki_…"> attribute is also supported. The
service stores SHA-256 token hashes and consumes invites atomically inside the
registration verify transaction as the credential is enrolled. closed mode returns 403
registration_closed; missing/invalid invites return invite_required/invalid_invite.

## Optional password/email foundation
PASSWORD_AUTH_ENABLED=true exposes POST /v1/inline/password/register, login, set,
reset/start, and reset/confirm. Registration requires username or email plus a
password, honors REGISTRATION_MODE and invite tokens, and returns the same { code,
redirect_uri } PKCE exchange shape. Login identifiers are normalized usernames or
verified email addresses only; failures use generic 401 invalid_credentials.
EMAIL_AUTH_ENABLED=true exposes POST /v1/inline/email/verify/start and confirm plus
POST /v1/inline/email/login/start and confirm. Unverified email never signs in or
links identities; passwordless email login dispatches a one-time eml_… code only
for active users with verified email while the start endpoint returns generic 202
responses. Password-issued id_tokens use acr urn:komisar:acr:password and amr
["pwd"], email-OTP id_tokens use acr urn:komisar:acr:email and amr ["otp"];
username-bearing users also emit preferred_username. Passkey users can set a
password at /password/set with a recent bearer id_token or RP credentials+sub.
Password users can add a passkey by sending that bearer id_token to
/v1/inline/credentials/add/options, then verifying the new attestation normally;
all methods resolve to the same pairwise sub.

## Backend exchange
\`\`\`ts
const res = await fetch("http://localhost:3000/v1/token", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    grant_type: "authorization_code",
    code,
    client_id: "default",
    client_secret: process.env.KOMISAR_CLIENT_SECRET,
    redirect_uri: "http://localhost:4000/callback",
    code_verifier: pending.codeVerifier,
  }),
});
const { id_token } = await res.json();
// Verify with /.well-known/jwks.json, issuer API_ORIGIN, audience CLIENT_ID.
\`\`\`

The optional \`email\` and \`email_verified\` claims appear only when the local
user row contains an email address. Non-empty \`roles\` contains sorted effective
RBAC roles and \`groups\` contains direct group memberships. \`ctx_hash\` echoes
the base64url SHA-256 of the ceremony's action_context and \`act.sub\` echoes the
delegated actor when the RP supplies action_context/actor at options time. Email
OTP login is available when EMAIL_AUTH_ENABLED=true; recovery notices use the
same configured \`EMAIL_PROVIDER\` delivery interface.
`;

function registerErrorHandlers(app: Hono<{ Variables: { requestId: string } }>) {
  app.notFound((c) =>
    c.json(
      {
        error: {
          code: "not_found",
          message: "route not found",
          requestId: c.get("requestId"),
        },
      },
      404,
    ),
  );

  app.onError((error, c) => {
    const reqId = c.get("requestId");
    if (error instanceof InvalidCursorError || error instanceof InvalidQueryError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: error.message,
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }
    if (error instanceof z.ZodError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: "invalid request shape",
            issues: error.issues.map((issue) => ({
              path: issue.path.join("."),
              message: issue.message,
            })),
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }
    if (error instanceof SyntaxError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: "malformed JSON request body",
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }

    const message = error instanceof Error ? error.message : String(error);
    if (message.includes("UNIQUE constraint failed") || message.includes("duplicate key value")) {
      return c.json(
        {
          error: {
            code: "conflict",
            message: "resource already exists",
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        409,
      );
    }

    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        service: "komisar-api",
        requestId: reqId,
        method: c.req.method,
        path: c.req.path,
        error: message,
      }),
    );
    return c.json(
      {
        error: {
          code: "internal",
          message: "internal server error",
          ...(reqId ? { requestId: reqId } : {}),
        },
      },
      500,
    );
  });
}

function structuredLogger(env: Env) {
  if (env.NODE_ENV === "test") {
    return async (_c: unknown, next: () => Promise<void>) => next();
  }
  if (env.NODE_ENV !== "production") return logger();
  const levels: Record<string, number> = { debug: 10, info: 20, warn: 30, error: 40 };
  const minLevel = levels[env.LOG_LEVEL] ?? 20;
  return async (
    c: {
      req: { method: string; path: string };
      res: { status: number };
      get: (key: string) => unknown;
    },
    next: () => Promise<void>,
  ) => {
    const start = Date.now();
    await next();
    const status = c.res.status;
    const level = status >= 500 ? "error" : status >= 400 ? "warn" : "info";
    if ((levels[level] ?? 20) >= minLevel) {
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          level,
          service: "komisar-api",
          requestId: c.get("requestId"),
          method: c.req.method,
          path: c.req.path,
          status,
          durationMs: Date.now() - start,
        }),
      );
    }
  };
}

export function buildApp(
  deps: AppDeps,
  opts: { rateLimiter?: RateLimiter | false } = {},
) {
  const app = new Hono<{ Variables: { requestId: string } }>();

  app.use("*", requestId());
  app.use("*", metricsMiddleware());
  app.use("*", structuredLogger(deps.env));
  app.use(
    "*",
    bodyLimit({
      maxSize: 64 * 1024,
      onError: (c) =>
        c.json(
          { error: { code: "payload_too_large", message: "request body exceeds 64 KiB" } },
          413,
        ),
    }),
  );
  app.use("*", async (c, next) => {
    await next();
    c.res.headers.set("x-content-type-options", "nosniff");
    if (deps.env.NODE_ENV === "production") {
      c.res.headers.set(
        "strict-transport-security",
        "max-age=31536000; includeSubDomains; preload",
      );
    }
    const contentType = c.res.headers.get("content-type") ?? "";
    if (
      contentType.includes("application/json") &&
      !c.res.headers.get("cache-control") &&
      c.req.path.startsWith("/v1/")
    ) {
      c.res.headers.set("cache-control", "no-store");
    }
  });

  const limiter: RateLimiter | null =
    opts.rateLimiter === false || deps.rateLimiter === null
      ? null
      : opts.rateLimiter ??
        deps.rateLimiter ??
        (deps.db.dialect === "postgres"
          ? createPostgresRateLimiter(deps.db)
          : createMemoryRateLimiter());
  const runtimeDeps: AppDeps = {
    ...deps,
    email: deps.email ?? createEmailProvider(deps.env),
    rateLimiter: limiter,
  };
  const extractIp = (c: {
    req: { header: (name: string) => string | undefined };
    env?: unknown;
  }) => reqMeta(c, deps.env).ip ?? "unknown";

  app.use("/v1/*", async (c, next) => {
    if (c.req.path === "/v1/elements.js" || c.req.method === "OPTIONS") return next();
    const serverToServer =
      c.req.path === "/v1/token" ||
      c.req.path === "/v1/users" ||
      c.req.path === "/v1/audit" ||
      c.req.path === "/v1/stats" ||
      c.req.path.startsWith("/v1/users/") ||
      c.req.path.startsWith("/v1/invites") ||
      c.req.path.startsWith("/v1/roles") ||
      c.req.path.startsWith("/v1/groups");
    const limit = serverToServer ? 300 : 30;
    if (limiter) {
      const bucketPath = c.req.path.split("/").slice(0, 4).join("/");
      const remaining = await limiter.check(`${extractIp(c)}:${bucketPath}`, limit, 60);
      if (remaining < 0) {
        c.header("retry-after", "60");
        return c.json(
          { error: { code: "rate_limited", message: "too many requests" } },
          429,
        );
      }
    }
    await next();
  });

  // Browser Web Component bundle, cached in-process with a content ETag.
  let elementsCache: { buf: Buffer; etag: string } | null = null;
  const loadElementsBundle = async () => {
    if (elementsCache) return elementsCache;
    const candidates = [
      process.env.KOMISAR_ELEMENTS_PATH,
      fileURLToPath(new URL("../../../sdks/web/dist/komisar.mjs", import.meta.url)),
      "/app/elements.js",
    ].filter((candidate): candidate is string => Boolean(candidate));
    for (const candidate of candidates) {
      const raw = await readFile(candidate, "utf8").catch(() => null);
      if (!raw) continue;
      const cleaned = raw.replace(/\n\/\/# sourceMappingURL=.*$/m, "\n");
      const buf = Buffer.from(cleaned, "utf8");
      const etag = `"${createHash("sha256").update(buf).digest("base64url").slice(0, 16)}"`;
      elementsCache = { buf, etag };
      return elementsCache;
    }
    return null;
  };

  app.get("/v1/elements.js", async (c) => {
    const bundle = await loadElementsBundle();
    if (!bundle) return c.notFound();
    if (c.req.header("if-none-match") === bundle.etag) return c.body(null, 304);
    c.header("content-type", "text/javascript; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    c.header("etag", bundle.etag);
    c.header("access-control-allow-origin", "*");
    return c.body(new Uint8Array(bundle.buf));
  });

  app.get("/llms.txt", (c) => {
    c.header("content-type", "text/plain; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    return c.body(LLMS_TXT);
  });

  let openapiCache: Buffer | null = null;
  const loadOpenapiSpec = async (): Promise<Buffer | null> => {
    if (openapiCache) return openapiCache;
    const candidates = [
      process.env.KOMISAR_OPENAPI_PATH,
      fileURLToPath(new URL("../../../openapi/openapi.yaml", import.meta.url)),
      "/app/openapi/openapi.yaml",
    ].filter((candidate): candidate is string => Boolean(candidate));
    for (const candidate of candidates) {
      const buf = await readFile(candidate).catch(() => null);
      if (buf) {
        openapiCache = buf;
        return openapiCache;
      }
    }
    return null;
  };

  app.get("/llms-full.txt", async (c) => {
    const spec = (await loadOpenapiSpec())?.toString("utf8") ?? "";
    c.header("content-type", "text/plain; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    return c.body(`${LLMS_TXT}\n---\n# OpenAPI 3.1 Specification\n\n\`\`\`yaml\n${spec}\n\`\`\`\n`);
  });

  app.get("/openapi.yaml", async (c) => {
    const spec = await loadOpenapiSpec();
    if (!spec) return c.notFound();
    c.header("content-type", "application/yaml; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    c.header("access-control-allow-origin", "*");
    return c.body(new Uint8Array(spec));
  });

  app.get("/", (c) =>
    c.json({
      service: "komisar",
      mode: "single-tenant-authentication-service",
      apiVersion: "v1",
      rpId: deps.env.RP_ID,
      issuer: deps.env.API_ORIGIN,
      discovery: {
        openidConfiguration: `${deps.env.API_ORIGIN}/.well-known/openid-configuration`,
        oauthAuthorizationServer: `${deps.env.API_ORIGIN}/.well-known/oauth-authorization-server`,
        jwks: `${deps.env.API_ORIGIN}/.well-known/jwks.json`,
        openapi: `${deps.env.API_ORIGIN}/openapi.yaml`,
        llmsTxt: `${deps.env.API_ORIGIN}/llms.txt`,
        llmsFullTxt: `${deps.env.API_ORIGIN}/llms-full.txt`,
      },
    }),
  );

  app.get("/metrics", async (c) => {
    if (!authenticateOperator(c, runtimeDeps).authorized) {
      return c.json(
        { error: { code: "unauthorized", message: "invalid operator token" } },
        401,
      );
    }
    if (limiter) {
      const remaining = await limiter.check(`${extractIp(c)}:/metrics`, 60, 60);
      if (remaining < 0) {
        c.header("retry-after", "60");
        return c.json(
          { error: { code: "rate_limited", message: "too many requests" } },
          429,
        );
      }
    }
    c.header("content-type", "text/plain; version=0.0.4; charset=utf-8");
    c.header("cache-control", "no-store");
    return c.body(await renderPrometheusMetrics(runtimeDeps));
  });

  app.route("/", healthRoutes(runtimeDeps));
  app.route("/", rbacRoutes(runtimeDeps));
  app.route("/", tokenRoutes(runtimeDeps));
  app.route("/", inviteRoutes(runtimeDeps));
  app.route("/", adminRoutes(runtimeDeps));
  app.route("/", accountRoutes(runtimeDeps));
  app.route("/", inlineRoutes(runtimeDeps));
  app.route("/", emailRoutes(runtimeDeps));
  app.route("/", passwordRoutes(runtimeDeps));
  app.route("/", powRoutes(runtimeDeps));

  registerErrorHandlers(app);
  return app;
}
