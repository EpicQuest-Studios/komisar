import { describe, expect, it } from "vitest";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet, type JWTPayload } from "jose";
import { envSchema, type Env } from "@komisar/config";
import {
  createDb,
  insertUser,
  updateUserEmail,
  type Db,
} from "@komisar/db";
import {
  derivePairwiseSub,
  normalizeEmail,
  userIdBytes,
  uuidv7,
} from "@komisar/crypto";
import { buildApp } from "../src/app.js";
import { ensureSigningKey } from "../src/lib/jwks.js";
import type { EmailMessage, EmailProvider } from "../src/lib/email.js";
import { jsonRequest, pkcePair } from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;

class CaptureEmailProvider implements EmailProvider {
  readonly name = "console" as const;
  readonly sent: { kind: string; message: EmailMessage }[] = [];
  async sendOtp(message: EmailMessage): Promise<void> {
    this.sent.push({ kind: "otp", message });
  }
  async sendRecoveryNotice(message: EmailMessage): Promise<void> {
    this.sent.push({ kind: "recovery_notice", message });
  }
}

interface Harness {
  app: ReturnType<typeof buildApp>;
  db: Db;
  env: Env;
  email: CaptureEmailProvider;
}

async function createHarness(
  overrides: Partial<Record<keyof Env, unknown>> = {},
  opts: { rateLimiter?: boolean } = {},
): Promise<Harness> {
  const env = envSchema.parse({
    NODE_ENV: "test",
    DATABASE_URL: ":memory:",
    API_ORIGIN: "http://localhost:3000",
    ALLOWED_ORIGINS: "http://localhost:3000,http://localhost:4000,http://localhost:5173",
    CLIENT_ID: "default",
    CLIENT_SECRET: "dev-client-secret-change-me",
    APP_SUB_PEPPER: "dev-only-change-me-32-bytes-minimum!!",
    JWKS_ENCRYPTION_KEY: "dev-jwks-key-change-me-32-bytes-min!!",
    EMAIL_AUTH_ENABLED: true,
    EMAIL_PROVIDER: "webhook",
    EMAIL_WEBHOOK_URL: "https://mailer.example.com/hook",
    ...overrides,
  });
  const db = await createDb(env.DATABASE_URL);
  await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY, env.JWKS_ENCRYPTION_KEY_PREVIOUS);
  const email = new CaptureEmailProvider();
  const app = buildApp(
    { env, db, email },
    opts.rateLimiter ? {} : { rateLimiter: false },
  );
  return { app, db, env, email };
}

async function insertEmailUser(
  h: Harness,
  input: { email: string; username?: string; verified?: boolean; status?: string },
) {
  const id = uuidv7();
  const email = normalizeEmail(input.email);
  const sub = derivePairwiseSub(
    h.env.APP_SUB_PEPPER,
    h.env.CLIENT_ID,
    userIdBytes(id),
  );
  await insertUser(h.db, {
    id,
    username: input.username ?? null,
    pairwiseSub: sub,
    email,
    emailVerifiedAt: input.verified === false ? null : Date.now(),
    status: input.status ?? "active",
  });
  return { id, email, sub };
}

async function emailLoginStart(
  h: Harness,
  email: string,
  opts: { ip?: string; origin?: string; redirectUri?: string } = {},
) {
  const { verifier, challenge } = pkcePair();
  const state = "email-state";
  const nonce = "email-nonce";
  const res = await jsonRequest(h.app, "/v1/inline/email/login/start", {
    email,
    redirect_uri: opts.redirectUri ?? REDIRECT_URI,
    code_challenge: challenge,
    state,
    nonce,
  }, {
    origin: opts.origin ?? RP_ORIGIN,
    ...(opts.ip ? { headers: { "x-forwarded-for": opts.ip } } : {}),
  });
  const body = await res.json() as Record<string, unknown>;
  return { res, body, verifier, challenge, state, nonce };
}

async function emailLoginConfirm(
  h: Harness,
  input: {
    token: string;
    verifier?: string;
    challenge: string;
    state?: string;
    nonce?: string;
    ip?: string;
    origin?: string;
    redirectUri?: string;
  },
) {
  const res = await jsonRequest(h.app, "/v1/inline/email/login/confirm", {
    token: input.token,
    redirect_uri: input.redirectUri ?? REDIRECT_URI,
    code_challenge: input.challenge,
    ...(input.state ? { state: input.state } : {}),
    ...(input.nonce ? { nonce: input.nonce } : {}),
  }, {
    origin: input.origin ?? RP_ORIGIN,
    ...(input.ip ? { headers: { "x-forwarded-for": input.ip } } : {}),
  });
  const body = await res.json() as Record<string, unknown>;
  return { res, body };
}

async function tokenExchange(
  h: Harness,
  input: { code: string; verifier: string },
) {
  return jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code: input.code,
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code_verifier: input.verifier,
  });
}

async function exchangeAndVerify(
  h: Harness,
  input: { code: string; verifier: string },
): Promise<{ idToken: string; claims: JWTPayload }> {
  const res = await tokenExchange(h, input);
  expect(res.status).toBe(200);
  const body = await res.json() as { id_token: string };
  const jwksRes = await h.app.request("http://test.local/.well-known/jwks.json");
  const jwks = createLocalJWKSet(await jwksRes.json() as JSONWebKeySet);
  const { payload } = await jwtVerify(body.id_token, jwks, {
    issuer: h.env.API_ORIGIN,
    audience: h.env.CLIENT_ID,
    algorithms: ["ES256"],
  });
  return { idToken: body.id_token, claims: payload };
}

const latestOtp = (h: Harness, email: string) => {
  const row = [...h.email.sent].reverse().find((entry) => entry.message.to === email);
  expect(row?.message.otp).toBeTruthy();
  return row!.message.otp!;
};

describe("passwordless email login", () => {
  it("returns 403 feature_disabled and omits discovery metadata when EMAIL_AUTH_ENABLED=false", async () => {
    const h = await createHarness({
      EMAIL_AUTH_ENABLED: false,
      EMAIL_PROVIDER: "disabled",
      EMAIL_WEBHOOK_URL: undefined,
    });
    for (const path of ["/v1/inline/email/login/start", "/v1/inline/email/login/confirm"]) {
      const res = await jsonRequest(h.app, path, {}, { origin: RP_ORIGIN });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("feature_disabled");
    }

    const discovery = await (await h.app.request("http://test.local/.well-known/openid-configuration")).json() as Record<string, unknown>;
    expect(discovery.inline_email_login_endpoint).toBeUndefined();
    expect(discovery.acr_values_supported).toEqual(["urn:komisar:acr:passkey"]);
  });

  it("always accepts start requests without dispatching tokens for unknown, unverified, or inactive email", async () => {
    const h = await createHarness();

    const unknown = await emailLoginStart(h, "nobody@example.com");
    expect(unknown.res.status).toBe(202);
    expect(unknown.body).toEqual({ ok: true });

    await insertEmailUser(h, { email: "unverified@example.com", verified: false });
    const unverified = await emailLoginStart(h, "UNVERIFIED@example.com");
    expect(unverified.res.status).toBe(202);

    await insertEmailUser(h, { email: "inactive@example.com", status: "disabled" });
    const inactive = await emailLoginStart(h, "inactive@example.com");
    expect(inactive.res.status).toBe(202);

    expect(h.email.sent).toHaveLength(0);
    const count = await h.db.get<{ count: number }>(
      "SELECT count(*) AS count FROM email_verifications WHERE purpose = ?",
      "email_login",
    );
    expect(count?.count).toBe(0);
  });

  it("completes verified-email OTP login through PKCE token exchange with email ACR/AMR and the same pairwise sub", async () => {
    const h = await createHarness();
    const user = await insertEmailUser(h, {
      email: "person@example.com",
      username: "email-person",
    });

    const start = await emailLoginStart(h, "PERSON@example.com");
    expect(start.res.status).toBe(202);
    expect(h.email.sent).toHaveLength(1);
    expect(h.email.sent[0]?.message.to).toBe("person@example.com");
    const otp = latestOtp(h, "person@example.com");
    expect(otp.startsWith("eml_")).toBe(true);

    const confirm = await emailLoginConfirm(h, {
      token: otp,
      verifier: start.verifier,
      challenge: start.challenge,
      state: start.state,
      nonce: start.nonce,
    });
    expect(confirm.res.status).toBe(200);
    expect(confirm.body.ok).toBe(true);
    expect(confirm.body.acr).toBe("urn:komisar:acr:email");
    expect(confirm.body.state).toBe(start.state);
    expect(confirm.body.redirect_uri).toBe(REDIRECT_URI);
    expect(String(confirm.body.code)).toMatch(/^pkc_/);
    const redirect = new URL(String(confirm.body.redirect));
    expect(redirect.searchParams.get("code")).toBe(confirm.body.code);
    expect(redirect.searchParams.get("state")).toBe(start.state);

    const token = await exchangeAndVerify(h, {
      code: confirm.body.code as string,
      verifier: start.verifier,
    });
    expect(token.claims.sub).toBe(user.sub);
    expect(token.claims.acr).toBe("urn:komisar:acr:email");
    expect(token.claims.amr).toEqual(["otp"]);
    expect(token.claims.nonce).toBe(start.nonce);
    expect(token.claims.email).toBe("person@example.com");
    expect(token.claims.email_verified).toBe(true);
    expect(token.claims.preferred_username).toBe("email-person");

    const audits = await h.db.all<{ action: string; actor: string; target: string | null }>(
      "SELECT action, actor, target FROM audit_events WHERE action IN (?, ?)",
      "email.login_started",
      "email.login",
    );
    expect(audits.map((row) => row.action)).toEqual(
      expect.arrayContaining(["email.login_started", "email.login"]),
    );
    for (const row of audits) {
      const serialized = JSON.stringify(row);
      expect(serialized).not.toContain(otp);
      expect(serialized).not.toContain(String(confirm.body.code));
      expect(serialized).not.toContain("person@example.com");
    }
  });

  it("rejects wrong and replayed email tokens and prevents authorization-code replay", async () => {
    const h = await createHarness();
    await insertEmailUser(h, { email: "replay@example.com" });
    const start = await emailLoginStart(h, "replay@example.com");
    const otp = latestOtp(h, "replay@example.com");

    const wrong = await emailLoginConfirm(h, {
      token: "eml_wrong-token",
      challenge: start.challenge,
    });
    expect(wrong.res.status).toBe(400);
    expect((wrong.body.error as { code: string }).code).toBe("invalid_code");

    const confirm = await emailLoginConfirm(h, {
      token: otp,
      challenge: start.challenge,
    });
    expect(confirm.res.status).toBe(200);

    const replayedEmailToken = await emailLoginConfirm(h, {
      token: otp,
      challenge: start.challenge,
    });
    expect(replayedEmailToken.res.status).toBe(400);
    expect((replayedEmailToken.body.error as { code: string }).code).toBe("invalid_code");

    const firstExchange = await tokenExchange(h, {
      code: confirm.body.code as string,
      verifier: start.verifier,
    });
    expect(firstExchange.status).toBe(200);
    const replayedCode = await tokenExchange(h, {
      code: confirm.body.code as string,
      verifier: start.verifier,
    });
    expect(replayedCode.status).toBe(400);
    expect(((await replayedCode.json()) as { error: { code: string } }).error.code).toBe("invalid_grant");
  });

  it("rejects confirmation when the user is no longer verified or active", async () => {
    const h = await createHarness();
    const unverified = await insertEmailUser(h, { email: "unverify-later@example.com" });
    const unverifiedStart = await emailLoginStart(h, "unverify-later@example.com");
    const unverifiedOtp = latestOtp(h, "unverify-later@example.com");
    expect(await updateUserEmail(h.db, unverified.id, unverified.email, null)).toBe(true);
    const unverifiedConfirm = await emailLoginConfirm(h, {
      token: unverifiedOtp,
      challenge: unverifiedStart.challenge,
    });
    expect(unverifiedConfirm.res.status).toBe(400);

    const inactive = await insertEmailUser(h, { email: "disable-later@example.com" });
    const inactiveStart = await emailLoginStart(h, "disable-later@example.com");
    const inactiveOtp = latestOtp(h, "disable-later@example.com");
    await h.db.run("UPDATE users SET status = ? WHERE id = ?", "disabled", inactive.id);
    const inactiveConfirm = await emailLoginConfirm(h, {
      token: inactiveOtp,
      challenge: inactiveStart.challenge,
    });
    expect(inactiveConfirm.res.status).toBe(400);
  });

  it("validates redirect_uri allowlisting and Origin binding before starting or confirming", async () => {
    const h = await createHarness();
    const disallowed = await emailLoginStart(h, "person@example.com", {
      redirectUri: "https://evil.example.com/callback",
      origin: "https://evil.example.com",
    });
    expect(disallowed.res.status).toBe(400);
    expect((disallowed.body.error as { code: string }).code).toBe("invalid_redirect_uri");

    const mismatched = await emailLoginStart(h, "person@example.com", {
      origin: "http://localhost:3000",
    });
    expect(mismatched.res.status).toBe(403);
    expect((mismatched.body.error as { code: string }).code).toBe("invalid_origin");
    expect(h.email.sent).toHaveLength(0);
  });

  it("rate limits repeated start requests per normalized email and confirm attempts per IP", async () => {
    const h = await createHarness({}, { rateLimiter: true });
    await insertEmailUser(h, { email: "rate@example.com" });
    const ip = "203.0.113.10";
    const startStatuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      startStatuses.push((await emailLoginStart(h, "RATE@example.com", { ip })).res.status);
    }
    expect(startStatuses.slice(0, 5)).toEqual([202, 202, 202, 202, 202]);
    expect(startStatuses[5]).toBe(429);

    const confirmIp = "203.0.113.11";
    const { challenge } = pkcePair();
    const confirmStatuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      confirmStatuses.push((await emailLoginConfirm(h, {
        token: `eml_invalid-${i}`,
        challenge,
        ip: confirmIp,
      })).res.status);
    }
    expect(confirmStatuses.slice(0, 10)).toEqual(Array(10).fill(400));
    expect(confirmStatuses[10]).toBe(429);
  });

  it("advertises the email login endpoint and email ACR when enabled", async () => {
    const h = await createHarness();
    const discovery = await (await h.app.request("http://test.local/.well-known/oauth-authorization-server")).json() as Record<string, unknown>;
    expect(discovery.inline_email_login_endpoint).toBe("http://localhost:3000/v1/inline/email/login/start");
    expect(discovery.acr_values_supported).toEqual([
      "urn:komisar:acr:passkey",
      "urn:komisar:acr:email",
    ]);
  });
});
