import { describe, expect, it, vi } from "vitest";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet, type JWTPayload } from "jose";
import { randomBytes, scryptSync } from "node:crypto";
import { envSchema, type Env } from "@komisar/config";
import {
  createDb,
  getPasswordCredentialByUserId,
  getUserByEmail,
  getUserByUsername,
  upsertPasswordCredential,
  type Db,
} from "@komisar/db";
import { buildApp } from "../src/app.js";
import { ensureSigningKey } from "../src/lib/jwks.js";
import type { EmailMessage, EmailProvider } from "../src/lib/email.js";
import { jsonRequest, operatorAuth, pkcePair } from "./helpers.js";

const counters = vi.hoisted(() => new Map<string, number>());

vi.mock("@simplewebauthn/server", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@simplewebauthn/server")>();
  return {
    ...mod,
    verifyRegistrationResponse: vi.fn(async (opts: { response: { id: string } }) => ({
      verified: true,
      registrationInfo: {
        fmt: "none",
        aaguid: "00000000-0000-0000-0000-000000000000",
        credential: {
          id: opts.response.id,
          publicKey: new Uint8Array([4, 1, 2, 3, 4]),
          counter: 0,
          transports: ["internal"],
        },
        credentialBackedUp: false,
        credentialDeviceType: "singleDevice",
        originVerified: true,
        rpIDVerified: true,
        attestationObject: new Uint8Array(),
      },
    })),
    verifyAuthenticationResponse: vi.fn(async (opts: { response: { id: string } }) => {
      const next = (counters.get(opts.response.id) ?? 0) + 1;
      counters.set(opts.response.id, next);
      return {
        verified: true,
        authenticationInfo: {
          newCounter: next,
          credentialID: opts.response.id,
          userVerified: true,
          credentialDeviceType: "singleDevice",
          credentialBackedUp: false,
          originVerified: true,
          rpIDVerified: true,
        },
      };
    }),
  };
});

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
const PASSWORD2 = "a completely new password";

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
    PASSWORD_AUTH_ENABLED: true,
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

async function exchangeAndVerify(
  h: Harness,
  input: { code: string; verifier: string },
): Promise<{ idToken: string; claims: JWTPayload }> {
  const res = await jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code: input.code,
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code_verifier: input.verifier,
  });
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

async function passwordRegister(
  h: Harness,
  input: { username?: string; email?: string; password?: string; inviteToken?: string },
) {
  const { verifier, challenge } = pkcePair();
  const state = `st-${randomBytes(6).toString("base64url")}`;
  const res = await jsonRequest(h.app, "/v1/inline/password/register", {
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    state,
    password: input.password ?? PASSWORD,
    ...(input.username ? { username: input.username } : {}),
    ...(input.email ? { email: input.email } : {}),
    ...(input.inviteToken ? { invite_token: input.inviteToken } : {}),
  }, { origin: RP_ORIGIN });
  const body = await res.json() as Record<string, unknown>;
  return { res, body, verifier, state };
}

async function passwordLogin(
  h: Harness,
  input: { identifier: string; password?: string },
) {
  const { verifier, challenge } = pkcePair();
  const res = await jsonRequest(h.app, "/v1/inline/password/login", {
    identifier: input.identifier,
    password: input.password ?? PASSWORD,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
  }, { origin: RP_ORIGIN });
  const body = await res.json() as Record<string, unknown>;
  return { res, body, verifier };
}

async function registerPasskey(h: Harness, credentialId = randomBytes(16).toString("base64url")) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/register/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(201);
  const initBody = await init.json() as { requestId: string; bindToken: string };
  const verify = await jsonRequest(h.app, "/v1/inline/register/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(201);
  const body = await verify.json() as { code: string };
  return { credentialId, code: body.code, verifier };
}

async function signInPasskey(h: Harness, credentialId: string) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/auth/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(200);
  const initBody = await init.json() as { requestId: string; bindToken: string };
  const verify = await jsonRequest(h.app, "/v1/inline/auth/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(200);
  const body = await verify.json() as { code: string };
  return { code: body.code, verifier };
}

const latestOtp = (h: Harness, email: string) => {
  const row = [...h.email.sent].reverse().find((entry) => entry.message.to === email);
  expect(row?.message.otp).toBeTruthy();
  return row!.message.otp!;
};

describe("username, email, and password authentication foundations", () => {
  it("is disabled by default and omits password/email discovery metadata", async () => {
    const h = await createHarness({
      PASSWORD_AUTH_ENABLED: false,
      EMAIL_AUTH_ENABLED: false,
      EMAIL_PROVIDER: "disabled",
      EMAIL_WEBHOOK_URL: undefined,
    });
    const passwordDisabled = await jsonRequest(h.app, "/v1/inline/password/register", {}, { origin: RP_ORIGIN });
    expect(passwordDisabled.status).toBe(404);
    expect(((await passwordDisabled.json()) as { error: { code: string } }).error.code).toBe("feature_disabled");
    for (const path of ["/v1/inline/email/verify/start", "/v1/inline/email/login/start"]) {
      const res = await jsonRequest(h.app, path, {}, { origin: RP_ORIGIN });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("feature_disabled");
    }
    const discovery = await (await h.app.request("http://test.local/.well-known/openid-configuration")).json() as Record<string, unknown>;
    expect(discovery.inline_password_register_endpoint).toBeUndefined();
    expect(discovery.inline_email_verify_endpoint).toBeUndefined();
    expect(discovery.inline_email_login_endpoint).toBeUndefined();
    expect(discovery.acr_values_supported).toEqual(["urn:komisar:acr:passkey"]);
  });

  it("registers and logs in by username with password acr, pwd amr, and preferred_username", async () => {
    const h = await createHarness();
    const registration = await passwordRegister(h, { username: "Alice_01" });
    expect(registration.res.status).toBe(201);
    expect(registration.body.code).toBeTruthy();
    expect(registration.body.email_verification_required).toBe(false);
    const registered = await exchangeAndVerify(h, {
      code: registration.body.code as string,
      verifier: registration.verifier,
    });
    expect(registered.claims.acr).toBe("urn:komisar:acr:password");
    expect(registered.claims.amr).toEqual(["pwd"]);
    expect(registered.claims.preferred_username).toBe("alice_01");

    const login = await passwordLogin(h, { identifier: "ALICE_01" });
    expect(login.res.status).toBe(200);
    const loggedIn = await exchangeAndVerify(h, {
      code: login.body.code as string,
      verifier: login.verifier,
    });
    expect(loggedIn.claims.sub).toBe(registered.claims.sub);
    expect(loggedIn.claims.acr).toBe("urn:komisar:acr:password");
    const userRow = await getUserByUsername(h.db, "alice_01");
    expect(userRow?.username).toBe("alice_01");
    expect(userRow?.pairwise_sub).toBe(registered.claims.sub);
  });

  it("upgrades a legacy scrypt credential to argon2id in place on successful login", async () => {
    const h = await createHarness();
    const registration = await passwordRegister(h, { username: "legacy-scrypt" });
    expect(registration.res.status).toBe(201);
    const user = await getUserByUsername(h.db, "legacy-scrypt");
    expect(user).toBeTruthy();

    const salt = randomBytes(16);
    const derived = scryptSync(PASSWORD, salt, 64, {
      N: 16_384,
      r: 8,
      p: 1,
      maxmem: 128 * 1024 * 1024,
    });
    const legacyHash = `$scrypt$n=16384,r=8,p=1$${salt.toString("base64url")}$${derived.toString("base64url")}`;
    await upsertPasswordCredential(h.db, {
      id: randomBytes(16).toString("base64url"),
      userId: user!.id,
      passwordHash: legacyHash,
      algorithm: "scrypt",
    });

    const login = await passwordLogin(h, { identifier: "legacy-scrypt" });
    expect(login.res.status).toBe(200);
    const upgraded = await getPasswordCredentialByUserId(h.db, user!.id);
    expect(upgraded?.password_hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(upgraded?.password_hash).not.toBe(legacyHash);
    expect(upgraded?.algorithm).toBe("argon2id");

    expect(
      (await passwordLogin(h, { identifier: "legacy-scrypt", password: "wrong password" })).res
        .status,
    ).toBe(401);
    expect((await passwordLogin(h, { identifier: "legacy-scrypt" })).res.status).toBe(200);
    const settled = await getPasswordCredentialByUserId(h.db, user!.id);
    expect(settled?.password_hash).toBe(upgraded?.password_hash);
  });

  it("rejects duplicate usernames and weak passwords", async () => {
    const h = await createHarness();
    expect((await passwordRegister(h, { username: "taken" })).res.status).toBe(201);
    const duplicate = await passwordRegister(h, { username: "TAKEN" });
    expect(duplicate.res.status).toBe(409);
    expect((duplicate.body.error as { code: string }).code).toBe("username_taken");
    const weak = await passwordRegister(h, { username: "weakling", password: "short" });
    expect(weak.res.status).toBe(400);
    expect((weak.body.error as { code: string }).code).toBe("password_too_weak");
  });

  it("enforces closed and invite registration modes for password registration", async () => {
    const closed = await createHarness({ REGISTRATION_MODE: "closed" });
    const closedAttempt = await passwordRegister(closed, { username: "closed-user" });
    expect(closedAttempt.res.status).toBe(403);
    expect((closedAttempt.body.error as { code: string }).code).toBe("registration_closed");

    const invite = await createHarness({ REGISTRATION_MODE: "invite" });
    expect((await passwordRegister(invite, { username: "no-invite" })).res.status).toBe(403);
    const mint = await jsonRequest(invite.app, "/v1/invites", {}, {
      headers: { authorization: operatorAuth(invite) },
    });
    const inviteBody = await mint.json() as { inviteToken: string };
    const good = await passwordRegister(invite, {
      username: "invited-user",
      inviteToken: inviteBody.inviteToken,
    });
    expect(good.res.status).toBe(201);
    const reused = await passwordRegister(invite, {
      username: "reused-invite",
      inviteToken: inviteBody.inviteToken,
    });
    expect(reused.res.status).toBe(403);
    expect((reused.body.error as { code: string }).code).toBe("invalid_invite");
  });

  it("verifies email before email login and prevents verified-email account linking conflicts", async () => {
    const h = await createHarness();
    const first = await passwordRegister(h, { username: "first", email: "Shared@Example.com" });
    expect(first.res.status).toBe(201);
    expect(first.body.email_verification_required).toBe(true);
    const second = await passwordRegister(h, { username: "second", email: "shared@example.com" });
    expect(second.res.status).toBe(201);
    expect(h.email.sent).toHaveLength(2);
    expect(await getUserByEmail(h.db, "shared@example.com")).toBeUndefined();

    const unverifiedLogin = await passwordLogin(h, { identifier: "shared@example.com" });
    expect(unverifiedLogin.res.status).toBe(401);
    expect((unverifiedLogin.body.error as { code: string }).code).toBe("invalid_credentials");

    const firstOtp = latestOtp(h, "shared@example.com");
    const confirmWrong = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
      email: "shared@example.com",
      token: "evt_wrong-token",
    }, { origin: RP_ORIGIN });
    expect(confirmWrong.status).toBe(400);

    const otps = h.email.sent.filter((entry) => entry.message.to === "shared@example.com").map((entry) => entry.message.otp!);
    const confirmFirst = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
      email: "SHARED@example.com",
      token: otps[0],
    }, { origin: RP_ORIGIN });
    expect(confirmFirst.status).toBe(200);
    expect((await getUserByEmail(h.db, "shared@example.com"))?.username).toBe("first");

    const confirmSecond = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
      email: "shared@example.com",
      token: otps[1],
    }, { origin: RP_ORIGIN });
    expect(confirmSecond.status).toBe(409);

    const login = await passwordLogin(h, { identifier: "SHARED@example.com" });
    expect(login.res.status).toBe(200);
    const token = await exchangeAndVerify(h, { code: login.body.code as string, verifier: login.verifier });
    expect(token.claims.email).toBe("shared@example.com");
    expect(token.claims.email_verified).toBe(true);
    expect(token.claims.preferred_username).toBe("first");
    void firstOtp;
  });

  it("resends verification through the inline start endpoint without exposing account existence", async () => {
    const h = await createHarness();
    await passwordRegister(h, { username: "resend-me", email: "resend@example.com" });
    h.email.sent.length = 0;
    const start = await jsonRequest(h.app, "/v1/inline/email/verify/start", {
      email: "RESEND@example.com",
    }, { origin: RP_ORIGIN });
    expect(start.status).toBe(202);
    expect(h.email.sent).toHaveLength(1);
    const unknown = await jsonRequest(h.app, "/v1/inline/email/verify/start", {
      email: "unknown@example.com",
    }, { origin: RP_ORIGIN });
    expect(unknown.status).toBe(202);
    expect(h.email.sent).toHaveLength(1);
    const confirm = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
      email: "resend@example.com",
      token: latestOtp(h, "resend@example.com"),
    }, { origin: RP_ORIGIN });
    expect(confirm.status).toBe(200);

    // Once verified, unauthenticated resend requests return 202 without sending redundant emails.
    h.email.sent.length = 0;
    const afterVerified = await jsonRequest(h.app, "/v1/inline/email/verify/start", {
      email: "resend@example.com",
    }, { origin: RP_ORIGIN });
    expect(afterVerified.status).toBe(202);
    expect(h.email.sent).toHaveLength(0);
  });

  it("resets passwords without account enumeration and rejects reset token replay", async () => {
    const h = await createHarness();
    await passwordRegister(h, { username: "reset-me", email: "reset@example.com" });
    const verify = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
      email: "reset@example.com",
      token: latestOtp(h, "reset@example.com"),
    }, { origin: RP_ORIGIN });
    expect(verify.status).toBe(200);
    h.email.sent.length = 0;

    const unknown = await jsonRequest(h.app, "/v1/inline/password/reset/start", {
      email: "nobody@example.com",
    }, { origin: RP_ORIGIN });
    expect(unknown.status).toBe(202);
    expect(h.email.sent).toHaveLength(0);
    const start = await jsonRequest(h.app, "/v1/inline/password/reset/start", {
      email: "RESET@example.com",
    }, { origin: RP_ORIGIN });
    expect(start.status).toBe(202);
    expect(h.email.sent).toHaveLength(1);

    const resetToken = latestOtp(h, "reset@example.com");
    const preResetLogin = await passwordLogin(h, { identifier: "reset-me", password: PASSWORD });
    expect(preResetLogin.res.status).toBe(200);
    const confirm = await jsonRequest(h.app, "/v1/inline/password/reset/confirm", {
      email: "reset@example.com",
      token: resetToken,
      password: PASSWORD2,
    }, { origin: RP_ORIGIN });
    expect(confirm.status).toBe(200);
    // Unexchanged authorization codes issued prior to password reset are revoked.
    const staleExchange = await jsonRequest(h.app, "/v1/token", {
      grant_type: "authorization_code",
      code: preResetLogin.body.code,
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_verifier: preResetLogin.verifier,
    });
    expect(staleExchange.status).toBe(400);
    expect((await passwordLogin(h, { identifier: "reset-me", password: PASSWORD })).res.status).toBe(401);
    expect((await passwordLogin(h, { identifier: "reset-me", password: PASSWORD2 })).res.status).toBe(200);
    const replay = await jsonRequest(h.app, "/v1/inline/password/reset/confirm", {
      email: "reset@example.com",
      token: resetToken,
      password: PASSWORD2,
    }, { origin: RP_ORIGIN });
    expect(replay.status).toBe(400);
  });

  it("lets a passkey user set username+password and then use either factor with the same sub", async () => {
    const h = await createHarness();
    const passkey = await registerPasskey(h);
    const passkeyToken = await exchangeAndVerify(h, { code: passkey.code, verifier: passkey.verifier });
    const set = await jsonRequest(h.app, "/v1/inline/password/set", {
      sub: passkeyToken.claims.sub,
      username: "combined-passkey",
      password: PASSWORD,
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.CLIENT_SECRET,
    }, { origin: RP_ORIGIN });
    expect(set.status).toBe(200);

    const login = await passwordLogin(h, { identifier: "combined-passkey" });
    expect(login.res.status).toBe(200);
    const passwordToken = await exchangeAndVerify(h, { code: login.body.code as string, verifier: login.verifier });
    expect(passwordToken.claims.sub).toBe(passkeyToken.claims.sub);
    expect(passwordToken.claims.acr).toBe("urn:komisar:acr:password");
    expect(passkeyToken.claims.acr).toBe("urn:komisar:acr:passkey");
    expect(passwordToken.claims.amr).toEqual(["pwd"]);
    expect(passwordToken.claims.preferred_username).toBe("combined-passkey");

    const deleteLastPasskey = await h.app.request(
      `http://test.local/v1/users/${passkeyToken.claims.sub}/credentials/${passkey.credentialId}`,
      {
        method: "DELETE",
        headers: {
          authorization: operatorAuth(h),
        },
      },
    );
    expect(deleteLastPasskey.status).toBe(200);
  });

  it("lets a password-authenticated user add a passkey with bearer id_token and use either factor", async () => {
    const h = await createHarness();
    const registration = await passwordRegister(h, { username: "password-first" });
    const passwordToken = await exchangeAndVerify(h, {
      code: registration.body.code as string,
      verifier: registration.verifier,
    });

    const credentialId = randomBytes(16).toString("base64url");
    const { verifier, challenge } = pkcePair();
    const options = await jsonRequest(h.app, "/v1/inline/credentials/add/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      device_name: "Laptop",
    }, { origin: RP_ORIGIN, headers: { authorization: `Bearer ${passwordToken.idToken}` } });
    expect(options.status).toBe(201);
    const optionsBody = await options.json() as { requestId: string; bindToken: string; stage?: string };
    expect(optionsBody.stage).toBe("create");
    const verify = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
      requestId: optionsBody.requestId,
      bindToken: optionsBody.bindToken,
      response: { id: credentialId, rawId: credentialId },
    }, { origin: RP_ORIGIN });
    expect(verify.status).toBe(200);

    const passkeyLogin = await signInPasskey(h, credentialId);
    const passkeyToken = await exchangeAndVerify(h, { code: passkeyLogin.code, verifier: passkeyLogin.verifier });
    expect(passkeyToken.claims.sub).toBe(passwordToken.claims.sub);
    expect(passkeyToken.claims.acr).toBe("urn:komisar:acr:passkey");
    expect(passkeyToken.claims.preferred_username).toBe("password-first");

    const passwordLoginAgain = await passwordLogin(h, { identifier: "password-first" });
    expect(passwordLoginAgain.res.status).toBe(200);
    void verifier;
  });

  it("accepts bearer id_token authentication for password set and rejects subject mismatch", async () => {
    const h = await createHarness();
    const registration = await passwordRegister(h, { username: "bearer-user" });
    const token = await exchangeAndVerify(h, {
      code: registration.body.code as string,
      verifier: registration.verifier,
    });
    const mismatch = await jsonRequest(h.app, "/v1/inline/password/set", {
      sub: "not-the-subject",
      password: PASSWORD2,
    }, { origin: RP_ORIGIN, headers: { authorization: `Bearer ${token.idToken}` } });
    expect(mismatch.status).toBe(403);
    const set = await jsonRequest(h.app, "/v1/inline/password/set", {
      password: PASSWORD2,
    }, { origin: RP_ORIGIN, headers: { authorization: `Bearer ${token.idToken}` } });
    expect(set.status).toBe(200);
    expect((await passwordLogin(h, { identifier: "bearer-user", password: PASSWORD2 })).res.status).toBe(200);
  });

  it("rate limits repeated password login failures", async () => {
    const h = await createHarness({}, { rateLimiter: true });
    await passwordRegister(h, { username: "rate-limited" });
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      statuses.push((await passwordLogin(h, { identifier: "rate-limited", password: "wrong password" })).res.status);
    }
    expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
    expect(statuses[5]).toBe(429);
  });

  it("advertises password and email endpoints when enabled", async () => {
    const h = await createHarness();
    const discovery = await (await h.app.request("http://test.local/.well-known/oauth-authorization-server")).json() as Record<string, unknown>;
    expect(discovery.inline_password_register_endpoint).toBe("http://localhost:3000/v1/inline/password/register");
    expect(discovery.inline_password_login_endpoint).toBe("http://localhost:3000/v1/inline/password/login");
    expect(discovery.inline_email_verify_endpoint).toBe("http://localhost:3000/v1/inline/email/verify/start");
    expect(discovery.inline_email_login_endpoint).toBe("http://localhost:3000/v1/inline/email/login/start");
    expect(discovery.acr_values_supported).toEqual([
      "urn:komisar:acr:passkey",
      "urn:komisar:acr:password",
      "urn:komisar:acr:email",
    ]);
    expect(discovery.claims_supported).toEqual(expect.arrayContaining(["preferred_username"]));
  });
});
