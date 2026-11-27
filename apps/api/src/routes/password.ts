import { Hono, type Context } from "hono";
import { isOriginAllowed, normalizeOrigin } from "@komisar/config";
import {
  InlinePasswordLoginRequestSchema,
  InlinePasswordRegisterRequestSchema,
  InlinePasswordSetRequestSchema,
  PasswordResetConfirmRequestSchema,
  PasswordResetStartRequestSchema,
  ACR_PASSWORD,
} from "@komisar/contracts";
import {
  hashPassword,
  needsPasswordRehash,
  normalizeEmail,
  normalizeUsername,
  sha256,
  uuidv7,
  validatePasswordStrength,
  verifyDummyPassword,
  verifyPassword,
} from "@komisar/crypto";
import {
  consumeEmailVerificationByTokenHash,
  consumeRegistrationInvite,
  findActiveRegistrationInviteByTokenHash,
  getPasswordCredentialByUserId,
  getUserByEmail,
  getUserById,
  getUserByUsername,
  insertAuthRequest,
  insertAuthorizationCode,
  insertEmailVerification,
  insertUser,
  revokePendingAuthStateForUser,
  updatePasswordHash,
  updateUserUsername,
  upsertPasswordCredential,
  type Db,
  type UserRow,
} from "@komisar/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { bodyClientCredentialsValid } from "../lib/body-client-auth.js";
import { newEmailChallenge, sendEmailChallenge } from "../lib/email-challenges.js";
import { authenticateBearerIdToken } from "../lib/id-token-auth.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { requirePow } from "../lib/pow.js";
import { abortTx, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";
import { emitSecurityEvent } from "../lib/webhooks.js";
import {
  mintAuthorizationCode,
  redirectWithCode,
  validateClientAndRedirect,
  type InlineCtx,
} from "./inline.js";

const err = (code: string, message: string) => ({ error: { code, message } });
const VERIFY_EMAIL_PURPOSE = "verify_email";
const PASSWORD_RESET_PURPOSE = "password_reset";

function normalizePasswordBody(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    client_id: record.client_id ?? record.clientId,
    client_secret: record.client_secret ?? record.clientSecret,
    redirect_uri: record.redirect_uri ?? record.redirectUri,
    code_challenge: record.code_challenge ?? record.codeChallenge,
    invite_token: record.invite_token ?? record.inviteToken,
    ...(typeof record.username === "string" ? { username: normalizeUsername(record.username) } : {}),
    ...(typeof record.email === "string" ? { email: normalizeEmail(record.email) } : {}),
    ...(typeof record.identifier === "string"
      ? { identifier: normalizeUsername(record.identifier) }
      : {}),
  };
}

function compactContext(ctx: InlineCtx): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(ctx).filter(([, value]) => value !== undefined),
  );
}

function validationErrorResponse(
  c: Context,
  validation: ReturnType<typeof validateClientAndRedirect>,
) {
  if (!("error" in validation)) return null;
  const message =
    validation.error === "invalid_client"
      ? "unknown client"
      : validation.error === "invalid_origin"
        ? "Origin header must match redirect_uri origin"
        : "redirect_uri origin is not allowed";
  return c.json(err(validation.error, message), validation.status);
}

function hashIdentifier(value: string): string {
  return sha256(value).toString("base64url");
}

function passwordStrengthValid(deps: AppDeps, password: string): boolean {
  return validatePasswordStrength(password, deps.env.PASSWORD_MIN_LENGTH);
}

async function insertPasswordAuthorizationGrant(
  tx: Db,
  input: {
    user: UserRow;
    kind: "password_register" | "password_login";
    redirectOrigin: string;
    ctx: InlineCtx;
  },
): Promise<{ code: string; requestId: string }> {
  const requestId = uuidv7();
  await insertAuthRequest(tx, {
    id: requestId,
    userId: input.user.id,
    kind: input.kind,
    challenge: sha256(input.ctx.codeChallenge),
    origin: input.redirectOrigin,
    context: compactContext(input.ctx),
    status: "approved",
    expiresAt: Date.now() + 5 * 60_000,
  });
  const { code, codeHash } = mintAuthorizationCode();
  await insertAuthorizationCode(tx, {
    id: uuidv7(),
    authRequestId: requestId,
    codeHash,
    expiresAt: Date.now() + 5 * 60_000,
  });
  return { code, requestId };
}

function registrationErrorStatus(code: string): 400 | 403 | 409 {
  if (code === "username_taken" || code === "email_taken") return 409;
  if (["registration_closed", "invite_required", "invalid_invite"].includes(code)) return 403;
  return 400;
}

export function passwordRoutes(deps: AppDeps) {
  const app = new Hono();

  app.use("/v1/inline/password/*", async (c, next) => {
    const requestOrigin = c.req.header("origin");
    if (requestOrigin && isOriginAllowed(deps.env, requestOrigin)) {
      c.header("access-control-allow-origin", normalizeOrigin(requestOrigin).origin);
      c.header("access-control-allow-methods", "POST, OPTIONS");
      c.header("access-control-allow-headers", "content-type, authorization");
      c.header("access-control-max-age", "600");
      c.header("vary", "Origin");
    }
    if (c.req.method === "OPTIONS") return c.body(null, 204);
    await next();
  });

  app.use("/v1/inline/password/*", async (c, next) => {
    if (!deps.env.PASSWORD_AUTH_ENABLED) {
      return c.json(err("feature_disabled", "password authentication is disabled"), 404);
    }
    await next();
  });

  app.post("/v1/inline/password/register", async (c) => {
    const body = InlinePasswordRegisterRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const validation = validateClientAndRedirect(deps, {
      clientId: body.client_id ?? deps.env.CLIENT_ID,
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = validationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (deps.env.REGISTRATION_MODE === "closed") {
      return c.json(err("registration_closed", "registration is closed"), 403);
    }
    if (!passwordStrengthValid(deps, body.password)) {
      return c.json(err("password_too_weak", "password does not meet the configured length policy"), 400);
    }

    let inviteId: string | undefined;
    if (deps.env.REGISTRATION_MODE === "invite") {
      if (!body.invite_token) {
        return c.json(err("invite_required", "a valid invite token is required for registration"), 403);
      }
      const invite = await findActiveRegistrationInviteByTokenHash(
        deps.db,
        sha256(body.invite_token),
      );
      if (!invite) {
        return c.json(
          err("invalid_invite", "invite token is invalid, expired, revoked, or already used"),
          403,
        );
      }
      inviteId = invite.id;
    }

    const powFailure = await requirePow(deps, c, body.pow, "register");
    if (powFailure) return powFailure;

    const passwordHash = await hashPassword(body.password);
    const emailVerification =
      body.email && deps.env.EMAIL_AUTH_ENABLED
        ? newEmailChallenge("evt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS)
        : null;
    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };

    const result = await transact(deps.db, async (tx) => {
      if (body.username && (await getUserByUsername(tx, body.username))) {
        abortTx("username_taken");
      }
      if (body.email && (await getUserByEmail(tx, body.email))) {
        abortTx("email_taken");
      }

      const userId = uuidv7();
      await insertUser(tx, {
        id: userId,
        username: body.username ?? null,
        pairwiseSub: pairwiseSubForUser(deps, userId),
        email: null,
        emailVerifiedAt: null,
      });
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId,
        passwordHash,
      });
      if (deps.env.REGISTRATION_MODE === "invite") {
        if (!inviteId) abortTx("invite_required");
        if (!(await consumeRegistrationInvite(tx, inviteId, userId))) {
          abortTx("invalid_invite");
        }
      }
      const user = await getUserById(tx, userId);
      if (!user) abortTx("invalid_request");
      const grant = await insertPasswordAuthorizationGrant(tx, {
        user,
        kind: "password_register",
        redirectOrigin: validation.redirectOrigin,
        ctx,
      });
      if (body.email && emailVerification) {
        await insertEmailVerification(tx, {
          id: emailVerification.id,
          userId,
          email: body.email,
          purpose: VERIFY_EMAIL_PURPOSE,
          tokenHash: emailVerification.tokenHash,
          expiresAt: emailVerification.expiresAt,
        });
      }
      const sub = pairwiseSubForUser(deps, userId);
      await audit(tx, "password.registered", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { user, grant };
    });

    if ("error" in result) {
      return c.json(
        err(result.error, "password registration failed"),
        registrationErrorStatus(result.error),
      );
    }

    if (body.email && emailVerification) {
      await sendEmailChallenge(deps.email!, {
        to: body.email,
        userId: result.user.id,
        token: emailVerification.token,
        subject: "Verify your email address",
        text: "A one-time email verification code is included in this message.",
      });
    }

    const redirect = redirectWithCode(ctx, result.grant.code);
    return c.json(
      {
        ok: true,
        acr: ACR_PASSWORD,
        code: result.grant.code,
        state: body.state,
        redirect,
        redirect_uri: body.redirect_uri,
        email_verification_required: Boolean(body.email && deps.env.EMAIL_AUTH_ENABLED),
      },
      201,
    );
  });

  app.post("/v1/inline/password/login", async (c) => {
    const body = InlinePasswordLoginRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const validation = validateClientAndRedirect(deps, {
      clientId: body.client_id ?? deps.env.CLIENT_ID,
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = validationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    const identifier = normalizeUsername(body.identifier);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-login", limit: 10, windowSeconds: 300 },
        {
          key: `password-login:${hashIdentifier(identifier)}`,
          limit: 5,
          windowSeconds: 300,
          perIp: false,
        },
      ])
    ) {
      c.header("retry-after", "300");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "password");
    if (powFailure) return powFailure;

    let user: UserRow | undefined;
    if (identifier.includes("@")) {
      const candidate = await getUserByEmail(deps.db, normalizeEmail(identifier));
      if (candidate?.email_verified_at !== null && candidate?.email_verified_at !== undefined) {
        user = candidate;
      }
    } else {
      user = await getUserByUsername(deps.db, identifier);
    }
    const credential = user ? await getPasswordCredentialByUserId(deps.db, user.id) : undefined;

    let passwordValid = false;
    if (user?.status === "active" && credential) {
      passwordValid = await verifyPassword(body.password, credential.password_hash);
    } else {
      await verifyDummyPassword(body.password);
    }
    if (!passwordValid || !user) {
      return c.json(err("invalid_credentials", "invalid username, email, or password"), 401);
    }

    const upgradedHash =
      credential && needsPasswordRehash(credential.password_hash)
        ? await hashPassword(body.password)
        : null;
    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };
    const result = await transact(deps.db, async (tx) => {
      const freshUser = await getUserById(tx, user.id);
      if (!freshUser || freshUser.status !== "active") abortTx("invalid_credentials");
      if (upgradedHash) await updatePasswordHash(tx, user.id, upgradedHash);
      const grant = await insertPasswordAuthorizationGrant(tx, {
        user: freshUser,
        kind: "password_login",
        redirectOrigin: validation.redirectOrigin,
        ctx,
      });
      const sub = pairwiseSubForUser(deps, freshUser.id);
      await audit(tx, "password.login", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { grant };
    });

    if ("error" in result) {
      return c.json(err("invalid_credentials", "invalid username, email, or password"), 401);
    }
    return c.json({
      ok: true,
      acr: ACR_PASSWORD,
      code: result.grant.code,
      state: body.state,
      redirect: redirectWithCode(ctx, result.grant.code),
      redirect_uri: body.redirect_uri,
    });
  });

  app.post("/v1/inline/password/set", async (c) => {
    const body = InlinePasswordSetRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    if (!passwordStrengthValid(deps, body.password)) {
      return c.json(err("password_too_weak", "password does not meet the configured length policy"), 400);
    }

    const authorization = c.req.header("authorization");
    const bearer = await authenticateBearerIdToken(deps, authorization);
    if (bearer.status === "invalid") {
      return c.json(err("unauthorized", "invalid bearer id_token"), 401);
    }

    let user: UserRow | undefined;
    if (bearer.status === "authenticated") {
      user = bearer.user;
      const bearerSub = pairwiseSubForUser(deps, user.id);
      if (body.sub && body.sub !== bearerSub) {
        return c.json(err("forbidden", "bearer token subject does not match sub"), 403);
      }
    } else {
      const hasRpCredential =
        body.client_id !== undefined ||
        body.client_secret !== undefined ||
        authorization?.startsWith("Basic ") === true;
      if (!hasRpCredential || !bodyClientCredentialsValid(deps, body, authorization)) {
        return c.json(err("invalid_client", "unknown client credentials"), 401);
      }
      if (!body.sub) {
        return c.json(err("bad_request", "sub is required with relying-party credentials"), 400);
      }
      user = await resolveUserBySub(deps, body.sub);
      if (!user || user.status !== "active") {
        return c.json(err("not_found", "user not found"), 404);
      }
    }

    const passwordHash = await hashPassword(body.password);
    const result = await transact(deps.db, async (tx) => {
      if (body.username) {
        const existing = await getUserByUsername(tx, body.username);
        if (existing && existing.id !== user.id) abortTx("username_taken");
        if (!(await updateUserUsername(tx, user.id, body.username))) abortTx("invalid_request");
      }
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        passwordHash,
      });
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(tx, "password.set", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { sub };
    });

    if ("error" in result) {
      if (result.error === "username_taken") {
        return c.json(err("username_taken", "username is already taken"), 409);
      }
      return c.json(err("invalid_request", "password could not be set"), 400);
    }
    const fresh = await getUserById(deps.db, user.id);
    return c.json({
      ok: true,
      sub: result.sub,
      username: fresh?.username ?? null,
      password_set: true,
    });
  });

  app.post("/v1/inline/password/reset/start", async (c) => {
    const body = PasswordResetStartRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-reset-start", limit: 10, windowSeconds: 600 },
        {
          key: `password-reset-start:${hashIdentifier(email)}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "password");
    if (powFailure) return powFailure;

    const user = await getUserByEmail(deps.db, email);
    if (user?.status === "active" && user.email_verified_at !== null) {
      const challenge = newEmailChallenge("prt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      await insertEmailVerification(deps.db, {
        id: challenge.id,
        userId: user.id,
        email,
        purpose: PASSWORD_RESET_PURPOSE,
        tokenHash: challenge.tokenHash,
        expiresAt: challenge.expiresAt,
      });
      await sendEmailChallenge(deps.email!, {
        to: email,
        userId: user.id,
        token: challenge.token,
        subject: "Reset your password",
        text: "A one-time password reset code is included in this message.",
      });
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(deps.db, "password.reset_started", sub, `user:${sub}`, reqMeta(c, deps.env));
    }
    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/password/reset/confirm", async (c) => {
    const body = PasswordResetConfirmRequestSchema.parse(
      normalizePasswordBody(await c.req.json()),
    );
    if (!passwordStrengthValid(deps, body.password)) {
      return c.json(err("password_too_weak", "password does not meet the configured length policy"), 400);
    }
    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "password-reset-confirm", limit: 10, windowSeconds: 600 },
        {
          key: `password-reset-confirm:${hashIdentifier(email)}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const passwordHash = await hashPassword(body.password);
    const result = await transact(deps.db, async (tx) => {
      const verification = await consumeEmailVerificationByTokenHash(
        tx,
        sha256(body.token),
        PASSWORD_RESET_PURPOSE,
      );
      if (!verification || normalizeEmail(verification.email) !== email || !verification.user_id) {
        abortTx("invalid_code");
      }
      const user = await getUserById(tx, verification.user_id);
      if (
        !user ||
        user.status !== "active" ||
        user.email !== email ||
        user.email_verified_at === null
      ) {
        abortTx("invalid_code");
      }
      await upsertPasswordCredential(tx, {
        id: uuidv7(),
        userId: user.id,
        passwordHash,
      });
      await revokePendingAuthStateForUser(tx, user.id);
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(tx, "password.reset", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { sub };
    });

    if ("error" in result) {
      return c.json(err("invalid_code", "password reset code is invalid or expired"), 400);
    }
    void emitSecurityEvent(deps, {
      type: "password.reset",
      sub: result.sub,
      actor: `user:${result.sub}`,
    });
    return c.json({ ok: true, password_reset: true });
  });

  return app;
}
