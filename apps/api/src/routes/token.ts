import { Hono } from "hono";
import { z } from "zod";
import {
  consumeAuthorizationCode,
  deleteCredentialForUser,
  deleteUser,
  getAuthRequest,
  getAuthorizationCodeByHash,
  getPasswordCredentialByUserId,
  getUserById,
  insertAssertion,
  listCredentialsForUser,
  listEffectiveRolesForUser,
  listGroupsForUser,
  parseTransports,
  setAuthRequestStatus,
  withTx,
} from "@komisar/db";
import {
  derivePairwiseSub,
  pkceVerify,
  sha256,
  signAssertion,
  userIdBytes,
  uuidv7,
} from "@komisar/crypto";
import { ACR_EMAIL, ACR_PASSKEY, ACR_PASSWORD } from "@komisar/contracts";
import type { AppDeps } from "../app.js";
import { ensureSigningKey, loadPublicJwks, loadSigningKey } from "../lib/jwks.js";
import { audit, reqMeta } from "../lib/audit.js";
import { clientCredentialsValid, parseBasicAuth } from "../lib/rp-auth.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { abortTx, transact } from "../lib/tx.js";
import { resolveUserBySub } from "../lib/user-resolution.js";
import { emitSecurityEvent } from "../lib/webhooks.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

interface CeremonyCtx {
  redirectUri: string;
  state?: string | undefined;
  nonce?: string | undefined;
  codeChallenge?: string | undefined;
  ctxHash?: string | undefined;
  actor?: string | undefined;
}

// Server-to-server operator authentication for the user-management endpoints:
// `Authorization: Bearer <OPERATOR_TOKEN>` (the only option for GET). The RP
// CLIENT_ID/CLIENT_SECRET pair authorizes only POST /v1/token.
function operatorAuthorized(
  c: Parameters<typeof authenticateOperator>[0],
  deps: AppDeps,
): boolean {
  return authenticateOperator(c, deps).authorized;
}

// The service is single-tenant. Pairwise subjects are resolved through the
// indexed users.pairwise_sub column, with a lazy legacy-row backfill fallback.
export function credentialDescriptor(row: {
  credential_id: string;
  device_name: string | null;
  transports: string;
  aaguid: string | null;
  backup_eligible: number | null;
  backup_state: number | null;
  last_used_at: number | null;
  created_at: number;
}) {
  return {
    credentialId: row.credential_id,
    deviceName: row.device_name,
    transports: parseTransports(row),
    aaguid: row.aaguid,
    backupEligible: row.backup_eligible === null ? null : row.backup_eligible === 1,
    backupState: row.backup_state === null ? null : row.backup_state === 1,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
  };
}

async function readTokenRequest(c: {
  req: {
    header: (name: string) => string | undefined;
    text: () => Promise<string>;
    json: () => Promise<unknown>;
  };
}): Promise<Record<string, unknown>> {
  const contentType = c.req.header("content-type") ?? "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    return Object.fromEntries(new URLSearchParams(await c.req.text()));
  }
  return (await c.req.json()) as Record<string, unknown>;
}

export function tokenRoutes(deps: AppDeps) {
  const app = new Hono();

  // RP backend exchanges the one-time authorization code for a short-lived
  // ES256 id_token. Supports JSON, RFC 6749 form encoding, and HTTP Basic auth.
  app.post("/v1/token", async (c) => {
    const raw = await readTokenRequest(c);
    const basic = parseBasicAuth(c.req.header("authorization"));
    if (!raw.client_id && basic.clientId) raw.client_id = basic.clientId;
    if (!raw.client_secret && basic.clientSecret) raw.client_secret = basic.clientSecret;

    const body = z
      .object({
        grant_type: z.literal("authorization_code").default("authorization_code"),
        code: z.string().min(8).max(256),
        client_id: z.string().min(1).max(256),
        client_secret: z.string().min(8).max(512),
        redirect_uri: z.url(),
        code_verifier: z.string().min(43).max(128),
      })
      .parse(raw);

    if (
      !clientCredentialsValid(
        body.client_id,
        body.client_secret,
        deps.env.CLIENT_ID,
        deps.env.CLIENT_SECRET,
      )
    ) {
      return c.json(err("invalid_client", "unknown client credentials"), 401);
    }

    let signingKey = await loadSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);
    signingKey ??= await ensureSigningKey(deps.db, deps.env.JWKS_ENCRYPTION_KEY);

    const prepared = await transact(deps.db, async (tx) => {
      const codeRow = await getAuthorizationCodeByHash(tx, sha256(body.code));
      if (!codeRow || codeRow.consumed_at !== null || codeRow.expires_at <= Date.now()) {
        abortTx("invalid_grant");
      }
      const request = await getAuthRequest(tx, codeRow.auth_request_id);
      if (!request || !request.user_id || request.status !== "approved") {
        abortTx("invalid_grant");
      }
      const ctx = JSON.parse(request.context) as CeremonyCtx;
      if (ctx.redirectUri !== body.redirect_uri) abortTx("invalid_grant");
      if (!ctx.codeChallenge || !pkceVerify(body.code_verifier, ctx.codeChallenge)) {
        abortTx("invalid_grant");
      }
      const user = await getUserById(tx, request.user_id);
      if (!user || user.status !== "active") abortTx("invalid_grant");
      const roles = await listEffectiveRolesForUser(tx, user.id);
      const groups = await listGroupsForUser(tx, user.id);
      if (!(await consumeAuthorizationCode(tx, codeRow.id))) {
        abortTx("invalid_grant");
      }
      if (!(await setAuthRequestStatus(tx, request.id, "consumed", "approved"))) {
        abortTx("invalid_grant");
      }

      const pairwiseSub = derivePairwiseSub(
        deps.env.APP_SUB_PEPPER,
        deps.env.CLIENT_ID,
        userIdBytes(user.id),
      );
      const jti = uuidv7();
      await insertAssertion(tx, {
        id: uuidv7(),
        authRequestId: request.id,
        jti,
      });
      await audit(tx, "token.exchanged", pairwiseSub, `rp:${deps.env.CLIENT_ID}`, reqMeta(c, deps.env));
      return {
        ctx,
        jti,
        pairwiseSub,
        user,
        roles,
        groups,
        authRequestId: request.id,
        kind: request.kind,
      };
    });

    if ("error" in prepared) {
      return c.json(err("invalid_grant", "token exchange failed"), 400);
    }

    const passwordAuth =
      prepared.kind === "password_register" || prepared.kind === "password_login";
    const emailAuth = prepared.kind === "email_login";
    const idToken = await signAssertion(signingKey, {
      iss: deps.env.API_ORIGIN,
      aud: deps.env.CLIENT_ID,
      sub: prepared.pairwiseSub,
      jti: prepared.jti,
      nonce: prepared.ctx.nonce,
      acr: emailAuth ? ACR_EMAIL : passwordAuth ? ACR_PASSWORD : ACR_PASSKEY,
      amr: emailAuth ? ["otp"] : passwordAuth ? ["pwd"] : undefined,
      ctxHash: prepared.ctx.ctxHash,
      actor: prepared.ctx.actor,
      preferredUsername: prepared.user.username ?? undefined,
      email: prepared.user.email ?? undefined,
      emailVerified: prepared.user.email ? prepared.user.email_verified_at !== null : undefined,
      roles: prepared.roles,
      groups: prepared.groups,
      authRequestId: prepared.authRequestId,
      expiresInSeconds: 120,
    });

    return c.json({
      id_token: idToken,
      assertion: idToken,
      token_type: "Bearer",
      expires_in: 120,
    });
  });

  // Operator-authenticated user descriptor lookup by pairwise subject.
  app.get("/v1/users/:sub", async (c) => {
    const sub = c.req.param("sub");
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const user = await resolveUserBySub(deps, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);
    const [credentials, passwordCred] = await Promise.all([
      listCredentialsForUser(deps.db, user.id),
      getPasswordCredentialByUserId(deps.db, user.id),
    ]);
    return c.json({
      sub,
      username: user.username,
      email: user.email,
      emailVerified: user.email !== null && user.email_verified_at !== null,
      status: user.status,
      createdAt: user.created_at,
      hasPassword: Boolean(passwordCred),
      passkeyCount: credentials.length,
    });
  });

  // Operator-driven GDPR Art. 17 erasure by pairwise subject.
  app.delete("/v1/users/:sub", async (c) => {
    const sub = c.req.param("sub");
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const user = await resolveUserBySub(deps, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const deleted = await withTx(deps.db, async (tx) => {
      const ok = await deleteUser(tx, user.id);
      if (ok) {
        await audit(tx, "user.erased", sub, "operator", reqMeta(c, deps.env));
      }
      return ok;
    });
    if (!deleted) return c.json(err("not_found", "user not found"), 404);
    void emitSecurityEvent(deps, { type: "user.erased", sub, actor: "operator" });
    return c.json({ ok: true });
  });

  // Operator-authenticated credential inventory for a pairwise subject. Returns
  // safe metadata only — public key material, counters, and handles never leave.
  app.get("/v1/users/:sub/credentials", async (c) => {
    const sub = c.req.param("sub");
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const user = await resolveUserBySub(deps, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const rows = await listCredentialsForUser(deps.db, user.id);
    return c.json({ sub, credentials: rows.map(credentialDescriptor) });
  });

  // Revoke one credential. The last passkey can be deleted only when the user
  // still has another sign-in method — a password credential, or a verified
  // email when EMAIL_AUTH_ENABLED enables email OTP login; otherwise erasure
  // belongs to DELETE /v1/users/:sub.
  app.delete("/v1/users/:sub/credentials/:credentialId", async (c) => {
    const sub = c.req.param("sub");
    const credentialId = c.req.param("credentialId");
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const user = await resolveUserBySub(deps, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);

    const result = await transact(deps.db, async (tx) => {
      // Locking the user row on PostgreSQL serializes concurrent revocations so
      // two simultaneous deletes cannot both pass the last-credential check.
      if (tx.dialect === "postgres") {
        await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", user.id);
      }
      const credentials = await listCredentialsForUser(tx, user.id);
      const target = credentials.find((row) => row.credential_id === credentialId);
      if (!target) abortTx("not_found");
      if (credentials.length <= 1) {
        const password = await getPasswordCredentialByUserId(tx, user.id);
        const emailOtpSignIn =
          deps.env.EMAIL_AUTH_ENABLED &&
          user.email !== null &&
          user.email_verified_at !== null;
        if (!password && !emailOtpSignIn) abortTx("last_credential");
      }
      if (!(await deleteCredentialForUser(tx, user.id, credentialId))) {
        abortTx("not_found");
      }
      await audit(
        tx,
        "credential.revoked",
        sub,
        "operator",
        reqMeta(c, deps.env),
      );
      return { remaining: credentials.length - 1 };
    });

    if ("error" in result) {
      if (result.error === "last_credential") {
        return c.json(
          err(
            "last_credential",
            "cannot revoke the last credential; use DELETE /v1/users/:sub for erasure",
          ),
          409,
        );
      }
      return c.json(err("not_found", "credential not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "credential.revoked",
      sub,
      actor: "operator",
      data: { credentialId },
    });
    return c.json({ ok: true, remainingCredentials: result.remaining });
  });

  app.get("/.well-known/jwks.json", async (c) => {
    const keys = await loadPublicJwks(deps.db);
    c.header("cache-control", "public, max-age=300");
    return c.json({ keys });
  });

  const acrValuesSupported = [
    ACR_PASSKEY,
    ...(deps.env.PASSWORD_AUTH_ENABLED ? [ACR_PASSWORD] : []),
    ...(deps.env.EMAIL_AUTH_ENABLED ? [ACR_EMAIL] : []),
  ];

  const discoveryDoc = () => ({
    issuer: deps.env.API_ORIGIN,
    token_endpoint: `${deps.env.API_ORIGIN}/v1/token`,
    jwks_uri: `${deps.env.API_ORIGIN}/.well-known/jwks.json`,
    inline_authorization_endpoint: `${deps.env.API_ORIGIN}/v1/inline/auth/options`,
    inline_registration_endpoint: `${deps.env.API_ORIGIN}/v1/inline/register/options`,
    inline_recovery_endpoint: `${deps.env.API_ORIGIN}/v1/inline/recover/options`,
    inline_credential_add_endpoint: `${deps.env.API_ORIGIN}/v1/inline/credentials/add/options`,
    ...(deps.env.PASSWORD_AUTH_ENABLED
      ? {
          inline_password_register_endpoint: `${deps.env.API_ORIGIN}/v1/inline/password/register`,
          inline_password_login_endpoint: `${deps.env.API_ORIGIN}/v1/inline/password/login`,
          inline_password_set_endpoint: `${deps.env.API_ORIGIN}/v1/inline/password/set`,
          inline_password_reset_endpoint: `${deps.env.API_ORIGIN}/v1/inline/password/reset/start`,
        }
      : {}),
    ...(deps.env.EMAIL_AUTH_ENABLED
      ? {
          inline_email_verify_endpoint: `${deps.env.API_ORIGIN}/v1/inline/email/verify/start`,
          inline_email_login_endpoint: `${deps.env.API_ORIGIN}/v1/inline/email/login/start`,
        }
      : {}),
    ...(deps.env.POW_ENABLED
      ? {
          pow_challenge_endpoint: `${deps.env.API_ORIGIN}/v1/pow/challenge`,
          pow_flows: deps.env.POW_PROTECT.split(",").map((flow) => flow.trim()).filter(Boolean),
          pow_difficulty: deps.env.POW_DIFFICULTY,
        }
      : {}),
    registration_mode: deps.env.REGISTRATION_MODE,
    rp_id_mode: deps.env.RP_ID_MODE,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    subject_types_supported: ["pairwise"],
    id_token_signing_alg_values_supported: ["ES256"],
    token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["openid", "email"],
    acr_values_supported: acrValuesSupported,
    claims_supported: [
      "iss",
      "sub",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "jti",
      "nonce",
      "acr",
      "amr",
      "rid",
      "ctx_hash",
      "act",
      ...(deps.env.PASSWORD_AUTH_ENABLED ? ["preferred_username"] : []),
      "email",
      "email_verified",
      "roles",
      "groups",
    ],
  });

  app.get("/.well-known/openid-configuration", (c) => {
    c.header("cache-control", "public, max-age=300");
    return c.json(discoveryDoc());
  });

  app.get("/.well-known/oauth-authorization-server", (c) => {
    c.header("cache-control", "public, max-age=300");
    return c.json(discoveryDoc());
  });

  return app;
}
