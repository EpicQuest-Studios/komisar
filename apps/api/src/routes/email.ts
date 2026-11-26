import { Hono, type Context } from "hono";
import {
  ACR_EMAIL,
  EmailVerificationConfirmRequestSchema,
  EmailVerificationStartRequestSchema,
  InlineEmailLoginConfirmRequestSchema,
  InlineEmailLoginStartRequestSchema,
} from "@komisar/contracts";
import { normalizeEmail, sha256, uuidv7 } from "@komisar/crypto";
import {
  consumeEmailVerificationByTokenHash,
  findLatestEmailVerificationByEmailAndPurpose,
  getUserByEmail,
  getUserById,
  insertAuthRequest,
  insertAuthorizationCode,
  insertEmailVerification,
  updateUserEmail,
} from "@komisar/db";
import { isOriginAllowed, normalizeOrigin } from "@komisar/config";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { bodyClientCredentialsValid } from "../lib/body-client-auth.js";
import { newEmailChallenge, sendEmailChallenge } from "../lib/email-challenges.js";
import { authenticateBearerIdToken } from "../lib/id-token-auth.js";
import { rateLimitExceeded } from "../lib/route-rate-limit.js";
import { requirePow } from "../lib/pow.js";
import { abortTx, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub } from "../lib/user-resolution.js";
import {
  mintAuthorizationCode,
  redirectWithCode,
  validateRedirectUri,
  type InlineCtx,
} from "./inline.js";

const err = (code: string, message: string) => ({ error: { code, message } });
const VERIFY_EMAIL_PURPOSE = "verify_email";
const EMAIL_LOGIN_PURPOSE = "email_login";

function normalizeVerificationBody(raw: unknown): unknown {
  if (!raw || typeof raw !== "object") return raw;
  const record = raw as Record<string, unknown>;
  return {
    ...record,
    client_id: record.client_id ?? record.clientId,
    client_secret: record.client_secret ?? record.clientSecret,
    redirect_uri: record.redirect_uri ?? record.redirectUri,
    code_challenge: record.code_challenge ?? record.codeChallenge,
    ...(typeof record.email === "string" ? { email: normalizeEmail(record.email) } : {}),
  };
}

function compactContext(ctx: InlineCtx): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(ctx).filter(([, value]) => value !== undefined),
  );
}

function redirectValidationErrorResponse(
  c: Context,
  validation: ReturnType<typeof validateRedirectUri>,
) {
  if (!("error" in validation)) return null;
  const message =
    validation.error === "invalid_origin"
      ? "Origin header must match redirect_uri origin"
      : "redirect_uri origin is not allowed";
  return c.json(err(validation.error, message), validation.status);
}

function hashIdentifier(value: string): string {
  return sha256(value).toString("base64url");
}

export function emailRoutes(deps: AppDeps) {
  const app = new Hono();

  app.use("/v1/inline/email/*", async (c, next) => {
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

  app.use("/v1/inline/email/*", async (c, next) => {
    if (!deps.env.EMAIL_AUTH_ENABLED) {
      return c.json(err("feature_disabled", "email authentication is disabled"), 403);
    }
    await next();
  });

  app.post("/v1/inline/email/login/start", async (c) => {
    const body = InlineEmailLoginStartRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const validation = validateRedirectUri(deps, {
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = redirectValidationErrorResponse(c, validation);
    if (failure) return failure;

    const email = normalizeEmail(body.email);
    const emailHash = hashIdentifier(email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-login-start", limit: 10, windowSeconds: 600 },
        { key: `email-login-start:${emailHash}`, limit: 5, windowSeconds: 600, perIp: false },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const powFailure = await requirePow(deps, c, body.pow, "email");
    if (powFailure) return powFailure;

    const user = await getUserByEmail(deps.db, email);
    if (user?.status === "active" && user.email_verified_at !== null) {
      const challenge = newEmailChallenge("eml", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      await insertEmailVerification(deps.db, {
        id: challenge.id,
        userId: user.id,
        email,
        purpose: EMAIL_LOGIN_PURPOSE,
        tokenHash: challenge.tokenHash,
        expiresAt: challenge.expiresAt,
      });
      await sendEmailChallenge(deps.email!, {
        to: email,
        userId: user.id,
        token: challenge.token,
        subject: "Your sign-in code",
        text: "A one-time email sign-in code is included in this message.",
      });
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(deps.db, "email.login_started", sub, `user:${sub}`, reqMeta(c, deps.env));
    }

    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/email/login/confirm", async (c) => {
    const body = InlineEmailLoginConfirmRequestSchema.parse(
      normalizeVerificationBody(await c.req.json()),
    );
    const validation = validateRedirectUri(deps, {
      redirectUri: body.redirect_uri,
      headerOrigin: c.req.header("origin"),
    });
    const failure = redirectValidationErrorResponse(c, validation);
    if (failure) return failure;
    if (!("redirectOrigin" in validation)) throw new Error("unreachable");

    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-login-confirm", limit: 10, windowSeconds: 600 },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const ctx: InlineCtx = {
      redirectUri: body.redirect_uri,
      state: body.state,
      nonce: body.nonce,
      codeChallenge: body.code_challenge,
    };
    const result = await transact(deps.db, async (tx) => {
      const verification = await consumeEmailVerificationByTokenHash(
        tx,
        sha256(body.token),
        EMAIL_LOGIN_PURPOSE,
      );
      if (!verification || !verification.user_id) abortTx("invalid_code");
      const user = await getUserById(tx, verification.user_id);
      if (
        !user ||
        user.status !== "active" ||
        user.email_verified_at === null ||
        user.email !== normalizeEmail(verification.email)
      ) {
        abortTx("invalid_code");
      }

      const requestId = uuidv7();
      await insertAuthRequest(tx, {
        id: requestId,
        userId: user.id,
        kind: "email_login",
        challenge: sha256(ctx.codeChallenge),
        origin: validation.redirectOrigin,
        context: compactContext(ctx),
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
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(tx, "email.login", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { code };
    });

    if ("error" in result) {
      return c.json(err("invalid_code", "email login code is invalid or expired"), 400);
    }
    return c.json({
      ok: true,
      acr: ACR_EMAIL,
      code: result.code,
      state: body.state,
      redirect: redirectWithCode(ctx, result.code),
      redirect_uri: body.redirect_uri,
    });
  });

  app.post("/v1/inline/email/verify/start", async (c) => {
    const raw = await c.req.json();
    const body = EmailVerificationStartRequestSchema.parse(normalizeVerificationBody(raw));
    const email = normalizeEmail(body.email);
    const emailHash = hashIdentifier(email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-verify-start", limit: 10, windowSeconds: 600 },
        { key: `email-verify-start:${emailHash}`, limit: 5, windowSeconds: 600, perIp: false },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const authorization = c.req.header("authorization");
    const bearer = await authenticateBearerIdToken(deps, authorization);
    if (bearer.status === "invalid") {
      return c.json(err("unauthorized", "invalid bearer id_token"), 401);
    }

    let target = bearer.status === "authenticated" ? bearer.user : undefined;
    if (!target) {
      const hasRpCredential =
        body.client_id !== undefined ||
        body.client_secret !== undefined ||
        authorization?.startsWith("Basic ") === true;
      if (hasRpCredential) {
        if (!bodyClientCredentialsValid(deps, body, authorization)) {
          return c.json(err("invalid_client", "unknown client credentials"), 401);
        }
        if (!body.sub) {
          return c.json(err("bad_request", "sub is required with relying-party credentials"), 400);
        }
        target = await resolveUserBySub(deps, body.sub);
        if (!target || target.status !== "active") {
          return c.json(err("not_found", "user not found"), 404);
        }
      }
    }

    if (!target) {
      const powFailure = await requirePow(deps, c, body.pow, "email");
      if (powFailure) return powFailure;

      const existingOwner = await getUserByEmail(deps.db, email);
      if (existingOwner?.email_verified_at !== null && existingOwner?.email_verified_at !== undefined) {
        return c.json({ ok: true }, 202);
      }
      const prior = await findLatestEmailVerificationByEmailAndPurpose(
        deps.db,
        email,
        VERIFY_EMAIL_PURPOSE,
      );
      if (prior?.user_id) {
        const candidate = await getUserById(deps.db, prior.user_id);
        if (candidate?.status === "active" && candidate.email_verified_at === null) {
          target = candidate;
        }
      }
    }

    if (target) {
      const owner = await getUserByEmail(deps.db, email);
      if (owner && owner.id !== target.id) {
        return c.json(err("conflict", "email is already associated with another user"), 409);
      }

      const challenge = newEmailChallenge("evt", deps.env.EMAIL_VERIFICATION_TTL_SECONDS);
      await insertEmailVerification(deps.db, {
        id: challenge.id,
        userId: target.id,
        email,
        purpose: VERIFY_EMAIL_PURPOSE,
        tokenHash: challenge.tokenHash,
        expiresAt: challenge.expiresAt,
      });
      await sendEmailChallenge(deps.email!, {
        to: email,
        userId: target.id,
        token: challenge.token,
        subject: "Verify your email address",
        text: "A one-time email verification code is included in this message.",
      });
      const sub = pairwiseSubForUser(deps, target.id);
      await audit(
        deps.db,
        "email.verification_started",
        sub,
        `user:${sub}`,
        reqMeta(c, deps.env),
      );
    }

    return c.json({ ok: true }, 202);
  });

  app.post("/v1/inline/email/verify/confirm", async (c) => {
    const raw = await c.req.json();
    const body = EmailVerificationConfirmRequestSchema.parse(normalizeVerificationBody(raw));
    const email = normalizeEmail(body.email);
    if (
      await rateLimitExceeded(deps, c, [
        { key: "email-verify-confirm", limit: 10, windowSeconds: 600 },
        {
          key: `email-verify-confirm:${hashIdentifier(email)}`,
          limit: 5,
          windowSeconds: 600,
          perIp: false,
        },
      ])
    ) {
      c.header("retry-after", "600");
      return c.json(err("rate_limited", "too many requests"), 429);
    }

    const result = await transact(deps.db, async (tx) => {
      const verification = await consumeEmailVerificationByTokenHash(
        tx,
        sha256(body.token),
        VERIFY_EMAIL_PURPOSE,
      );
      if (!verification || normalizeEmail(verification.email) !== email || !verification.user_id) {
        abortTx("invalid_code");
      }
      const user = await getUserById(tx, verification.user_id);
      if (!user || user.status !== "active") abortTx("invalid_code");
      const owner = await getUserByEmail(tx, email);
      if (owner && owner.id !== user.id) abortTx("conflict");
      if (!(await updateUserEmail(tx, user.id, email, Date.now()))) abortTx("invalid_request");
      const sub = pairwiseSubForUser(deps, user.id);
      await audit(tx, "email.verified", sub, `user:${sub}`, reqMeta(c, deps.env));
      return { email };
    });

    if ("error" in result) {
      if (result.error === "conflict" || result.error === "email_taken") {
        return c.json(err("conflict", "email is already verified on another user"), 409);
      }
      return c.json(err("invalid_code", "email verification code is invalid or expired"), 400);
    }
    return c.json({ ok: true, email: result.email, email_verified: true });
  });

  return app;
}
