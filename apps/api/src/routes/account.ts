import { Hono, type Context } from "hono";
import type { JWTPayload } from "jose";
import { isOriginAllowed, normalizeOrigin } from "@komisar/config";
import {
  consumeActiveRecoveryCodesForUser,
  deleteCredentialForUser,
  deleteUser,
  getPasswordCredentialByUserId,
  getUserById,
  insertRecoveryCodes,
  listCredentialsForUser,
} from "@komisar/db";
import { hmacSha256, newRecoveryCode, uuidv7 } from "@komisar/crypto";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { authenticateBearerIdToken } from "../lib/id-token-auth.js";
import { abortTx, transact } from "../lib/tx.js";
import { emitSecurityEvent } from "../lib/webhooks.js";
import { credentialDescriptor } from "./token.js";

const err = (code: string, message: string) => ({ error: { code, message } });

// Destructive self-service actions demand a recent interactive sign-in, not
// just a still-valid id_token. auth_time must be at most 15 minutes old.
const FRESH_AUTH_WINDOW_SECONDS = 900;

async function requireAccountUser(deps: AppDeps, c: Context) {
  const bearer = await authenticateBearerIdToken(deps, c.req.header("authorization"));
  if (bearer.status !== "authenticated" || typeof bearer.claims.sub !== "string") {
    return {
      failure: c.json(err("unauthorized", "a valid bearer id_token is required"), 401),
    } as const;
  }
  return { user: bearer.user, sub: bearer.claims.sub, claims: bearer.claims } as const;
}

function staleAuthFailure(c: Context, claims: JWTPayload) {
  const authTime = claims.auth_time;
  const fresh =
    typeof authTime === "number" &&
    Number.isFinite(authTime) &&
    Math.floor(Date.now() / 1000) - authTime <= FRESH_AUTH_WINDOW_SECONDS;
  return fresh
    ? null
    : c.json(
        err("reauth_required", "re-authenticate to perform this action"),
        403,
      );
}

// User-scoped self-service account management: every endpoint authenticates
// the end user with Authorization: Bearer <id_token> verified against this
// service's public JWKS (iss=API_ORIGIN, aud=CLIENT_ID, active user). No
// operator token and no RP client credentials are accepted here.
export function accountRoutes(deps: AppDeps) {
  const app = new Hono();

  // Same allowlist-driven CORS as the other inline surfaces, but this surface
  // also serves GET/DELETE so preflights must advertise those methods.
  app.use("/v1/inline/account/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "GET, POST, DELETE, OPTIONS");
      c.header("access-control-allow-headers", "content-type, authorization");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  // Own-account inventory: safe credential metadata plus password presence —
  // public keys, counters, and hashes never leave the service.
  app.get("/v1/inline/account/credentials", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;

    const credentials = await listCredentialsForUser(deps.db, auth.user.id);
    const password = await getPasswordCredentialByUserId(deps.db, auth.user.id);
    return c.json({
      sub: auth.sub,
      username: auth.user.username,
      email: auth.user.email,
      emailVerified: auth.user.email !== null && auth.user.email_verified_at !== null,
      hasPassword: password !== undefined,
      credentials: credentials.map(credentialDescriptor),
    });
  });

  // Revoke one of the user's own passkeys. The last sign-in method is
  // protected: a password credential — or, when EMAIL_AUTH_ENABLED is on, a
  // verified email that can still receive sign-in OTPs — must remain;
  // otherwise erasing it is an account-deletion decision (DELETE
  // /v1/inline/account), not a credential-revocation one.
  app.delete("/v1/inline/account/credentials/:credentialId", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;

    const credentialId = c.req.param("credentialId");
    const result = await transact(deps.db, async (tx) => {
      // Locking the user row on PostgreSQL serializes concurrent revocations so
      // two simultaneous deletes cannot both pass the last-credential check.
      if (tx.dialect === "postgres") {
        await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", auth.user.id);
      }
      const credentials = await listCredentialsForUser(tx, auth.user.id);
      const target = credentials.find((row) => row.credential_id === credentialId);
      if (!target) abortTx("not_found");
      if (credentials.length <= 1) {
        const password = await getPasswordCredentialByUserId(tx, auth.user.id);
        const emailOtpSignIn =
          deps.env.EMAIL_AUTH_ENABLED &&
          auth.user.email !== null &&
          auth.user.email_verified_at !== null;
        if (!password && !emailOtpSignIn) abortTx("last_credential");
      }
      if (!(await deleteCredentialForUser(tx, auth.user.id, credentialId))) {
        abortTx("not_found");
      }
      await audit(
        tx,
        "credential.revoked",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { remaining: credentials.length - 1 };
    });

    if ("error" in result) {
      if (result.error === "last_credential") {
        return c.json(
          err(
            "last_credential",
            "cannot revoke the last credential; add another sign-in method or use DELETE /v1/inline/account for erasure",
          ),
          409,
        );
      }
      return c.json(err("not_found", "credential not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "credential.revoked",
      sub: auth.sub,
      actor: `user:${auth.sub}`,
      data: { credentialId },
    });
    return c.json({ ok: true, remainingCredentials: result.remaining });
  });

  // Rotate the account's recovery-code set: all active codes are consumed and
  // exactly ten fresh pkr-… codes are returned once in this response.
  app.post("/v1/inline/account/recovery-codes/rotate", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;

    const result = await transact(deps.db, async (tx) => {
      const user = await getUserById(tx, auth.user.id);
      if (!user || user.status !== "active") abortTx("unauthorized");
      await consumeActiveRecoveryCodesForUser(tx, user.id);
      const recoveryCodes = Array.from({ length: 10 }, () => newRecoveryCode());
      await insertRecoveryCodes(
        tx,
        user.id,
        recoveryCodes.map((code) => ({
          id: uuidv7(),
          codeHmac: hmacSha256(deps.env.APP_SUB_PEPPER, code),
        })),
      );
      await audit(
        tx,
        "recovery_codes.rotated",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { recoveryCodes };
    });

    if ("error" in result) {
      return c.json(err("unauthorized", "a valid bearer id_token is required"), 401);
    }
    return c.json({ recoveryCodes: result.recoveryCodes });
  });

  // Self-service GDPR Art. 17 erasure. The users-row delete cascades passkeys,
  // the password credential, recovery codes, email verification rows, and RBAC
  // assignments; auth_requests keep no user link. Irreversible — a fresh
  // auth_time is mandatory.
  app.delete("/v1/inline/account", async (c) => {
    const auth = await requireAccountUser(deps, c);
    if ("failure" in auth) return auth.failure;
    const stale = staleAuthFailure(c, auth.claims);
    if (stale) return stale;

    const result = await transact(deps.db, async (tx) => {
      if (tx.dialect === "postgres") {
        await tx.get("SELECT id FROM users WHERE id = ? FOR UPDATE", auth.user.id);
      }
      if (!(await deleteUser(tx, auth.user.id))) abortTx("not_found");
      await audit(
        tx,
        "user.erased",
        auth.sub,
        `user:${auth.sub}`,
        reqMeta(c, deps.env),
      );
      return { erased: true };
    });

    if ("error" in result) {
      return c.json(err("not_found", "user not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "user.erased",
      sub: auth.sub,
      actor: `user:${auth.sub}`,
    });
    return c.json({ ok: true, erased: true });
  });

  return app;
}
