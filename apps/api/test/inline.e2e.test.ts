import { describe, expect, it, vi } from "vitest";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet, type JWTPayload } from "jose";
import { randomBytes } from "node:crypto";
import {
  countActiveRecoveryCodesForUser,
  getRegistrationInviteById,
  listCredentialsForUser,
  listUsers,
  updateUserEmail,
} from "@komisar/db";
import { envSchema } from "@komisar/config";
import { buildApp } from "../src/app.js";
import { createTestHarness, jsonRequest, operatorAuth, pkcePair, type TestHarness } from "./helpers.js";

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

async function startRegistration(h: TestHarness, inviteToken?: string) {
  const { verifier, challenge } = pkcePair();
  const state = `st-${randomBytes(8).toString("base64url")}`;
  const nonce = `nn-${randomBytes(8).toString("base64url")}`;
  const response = await jsonRequest(h.app, "/v1/inline/register/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
    ...(inviteToken ? { invite_token: inviteToken } : {}),
  }, { origin: RP_ORIGIN });
  const body = await response.json() as {
    requestId?: string;
    bindToken?: string;
    error?: { code?: string };
  };
  return { response, body, verifier, state, nonce };
}

async function verifyRegistration(
  h: TestHarness,
  start: Awaited<ReturnType<typeof startRegistration>>,
  credentialId: string,
) {
  return jsonRequest(h.app, "/v1/inline/register/verify", {
    requestId: start.body.requestId,
    bindToken: start.body.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin: RP_ORIGIN });
}

async function registerPasskey(
  h: TestHarness,
  credentialId = randomBytes(16).toString("base64url"),
  inviteToken?: string,
) {
  const start = await startRegistration(h, inviteToken);
  expect(start.response.status).toBe(201);
  const verify = await verifyRegistration(h, start, credentialId);
  expect(verify.status).toBe(201);
  const body = await verify.json() as {
    ok: boolean;
    code: string;
    redirect: string;
    recoveryCodes: string[];
  };
  expect(body.ok).toBe(true);
  return {
    ...body,
    credentialId,
    verifier: start.verifier,
    state: start.state,
    nonce: start.nonce,
  };
}

async function signInPasskey(h: TestHarness, credentialId: string) {
  const { verifier, challenge } = pkcePair();
  const state = `st-${randomBytes(8).toString("base64url")}`;
  const nonce = `nn-${randomBytes(8).toString("base64url")}`;
  const init = await jsonRequest(h.app, "/v1/inline/auth/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(200);
  const initBody = await init.json() as { requestId: string; bindToken: string };
  const verify = await jsonRequest(h.app, "/v1/inline/auth/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(200);
  const body = await verify.json() as { ok: boolean; code: string; redirect: string };
  expect(body.ok).toBe(true);
  return { ...body, verifier, state, nonce };
}

async function recoverPasskey(
  h: TestHarness,
  recoveryCode: string,
  credentialId = randomBytes(16).toString("base64url"),
) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/recover/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    recovery_code: recoveryCode,
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(201);
  const initBody = await init.json() as { requestId: string; bindToken: string };
  const verify = await jsonRequest(h.app, "/v1/inline/recover/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(200);
  const body = await verify.json() as {
    ok: boolean;
    code: string;
    recoveryCodes: string[];
  };
  expect(body.ok).toBe(true);
  return { ...body, credentialId, verifier };
}

async function addPasskey(
  h: TestHarness,
  existingCredentialId: string,
  newCredentialId = randomBytes(16).toString("base64url"),
  deviceName?: string,
) {
  const { verifier, challenge } = pkcePair();
  const state = `st-${randomBytes(8).toString("base64url")}`;
  const init = await jsonRequest(h.app, "/v1/inline/credentials/add/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    ...(deviceName ? { device_name: deviceName } : {}),
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(201);
  const initBody = await init.json() as { requestId: string; bindToken: string };

  const assert = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: existingCredentialId, rawId: existingCredentialId },
  }, { origin: RP_ORIGIN });
  expect(assert.status).toBe(200);
  const assertBody = await assert.json() as {
    ok: boolean;
    stage: string;
    bindToken: string;
    options: Record<string, unknown>;
  };
  expect(assertBody.ok).toBe(true);
  expect(assertBody.stage).toBe("create");
  expect(assertBody.bindToken).not.toBe(initBody.bindToken);

  const verify = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: assertBody.bindToken,
    response: { id: newCredentialId, rawId: newCredentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(200);
  const body = await verify.json() as {
    ok: boolean;
    stage: string;
    code: string;
    redirect: string;
  };
  expect(body.ok).toBe(true);
  expect(body.stage).toBe("complete");
  return { ...body, credentialId: newCredentialId, verifier, state };
}

async function mintInvite(
  h: TestHarness,
  input: { expiresInSeconds?: number; label?: string } = {},
) {
  const res = await jsonRequest(h.app, "/v1/invites", {
    ...(input.expiresInSeconds ? { expires_in_seconds: input.expiresInSeconds } : {}),
    ...(input.label ? { label: input.label } : {}),
  }, { headers: { authorization: operatorAuth(h) } });
  expect(res.status).toBe(201);
  return await res.json() as { inviteId: string; inviteToken: string; expiresAt: number };
}

async function exchangeCode(
  h: TestHarness,
  input: { code: string; verifier: string; secret?: string; redirectUri?: string },
) {
  return jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code: input.code,
    client_id: h.env.CLIENT_ID,
    client_secret: input.secret ?? h.env.CLIENT_SECRET,
    redirect_uri: input.redirectUri ?? REDIRECT_URI,
    code_verifier: input.verifier,
  });
}

async function verifyIdToken(h: TestHarness, idToken: string): Promise<JWTPayload> {
  const res = await h.app.request("http://test.local/.well-known/jwks.json");
  expect(res.status).toBe(200);
  const jwks = createLocalJWKSet(await res.json() as JSONWebKeySet);
  const { payload } = await jwtVerify(idToken, jwks, {
    issuer: h.env.API_ORIGIN,
    audience: h.env.CLIENT_ID,
    algorithms: ["ES256"],
  });
  return payload;
}

async function exchangeAndVerify(h: TestHarness, code: string, verifier: string) {
  const token = await exchangeCode(h, { code, verifier });
  expect(token.status).toBe(200);
  const body = await token.json() as { id_token: string; token_type: string; expires_in: number };
  expect(body.token_type).toBe("Bearer");
  expect(body.expires_in).toBe(120);
  return verifyIdToken(h, body.id_token);
}

describe("single-tenant SQLite passkey authentication e2e", () => {
  it("registers inline, mints 10 recovery codes, signs in, exchanges PKCE, and verifies ES256 JWT", async () => {
    const h = await createTestHarness();
    const pending = await startRegistration(h);
    expect(pending.response.status).toBe(201);
    expect(await listUsers(h.db)).toHaveLength(0);

    const registration = await registerPasskey(h);
    expect(registration.recoveryCodes).toHaveLength(10);
    expect(new Set(registration.recoveryCodes).size).toBe(10);
    expect(registration.recoveryCodes[0]).toMatch(/^pkr-[A-Za-z0-9_-]{8}-[A-Za-z0-9_-]{8}$/);
    expect(new URL(registration.redirect).origin).toBe(RP_ORIGIN);

    const login = await signInPasskey(h, registration.credentialId);
    const claims = await exchangeAndVerify(h, login.code, login.verifier);
    expect(claims.sub).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(claims.acr).toBe("urn:komisar:acr:passkey");
    expect(claims.nonce).toBe(login.nonce);
    expect(claims.email).toBeUndefined();
    expect(claims.email_verified).toBeUndefined();

    const [user] = await listUsers(h.db);
    expect(user).toBeTruthy();
    expect(await countActiveRecoveryCodesForUser(h.db, user!.id)).toBe(10);
    expect(await listCredentialsForUser(h.db, user!.id)).toHaveLength(1);
  });

  it("emits email and email_verified claims only when the user row carries email", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const [user] = await listUsers(h.db);
    expect(await updateUserEmail(h.db, user!.id, "person@example.com", Date.now())).toBe(true);

    const login = await signInPasskey(h, registration.credentialId);
    const claims = await exchangeAndVerify(h, login.code, login.verifier);
    expect(claims.email).toBe("person@example.com");
    expect(claims.email_verified).toBe(true);
  });

  it("recovers with a pkr code onto the same identity and rotates/recovery-code replay protection", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const initialClaims = await exchangeAndVerify(h, registration.code, registration.verifier);

    const recovery = await recoverPasskey(h, registration.recoveryCodes[0]!);
    const recoveredClaims = await exchangeAndVerify(h, recovery.code, recovery.verifier);
    expect(recoveredClaims.sub).toBe(initialClaims.sub);
    expect(recovery.recoveryCodes).toHaveLength(10);
    expect(recovery.recoveryCodes[0]).not.toBe(registration.recoveryCodes[0]);

    const reused = await jsonRequest(h.app, "/v1/inline/recover/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
      recovery_code: registration.recoveryCodes[0],
    }, { origin: RP_ORIGIN });
    expect(reused.status).toBe(400);

    const rotatedReuse = await jsonRequest(h.app, "/v1/inline/recover/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
      recovery_code: registration.recoveryCodes[1],
    }, { origin: RP_ORIGIN });
    expect(rotatedReuse.status).toBe(400);

    const login = await signInPasskey(h, recovery.credentialId);
    const loginClaims = await exchangeAndVerify(h, login.code, login.verifier);
    expect(loginClaims.sub).toBe(initialClaims.sub);
  });

  it("rejects wrong client secrets, wrong PKCE verifiers, code replay, and unallowed origins", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);

    const wrongSecret = await exchangeCode(h, {
      code: registration.code,
      verifier: registration.verifier,
      secret: "wrong-client-secret",
    });
    expect(wrongSecret.status).toBe(401);

    const wrongVerifier = await exchangeCode(h, {
      code: registration.code,
      verifier: randomBytes(32).toString("base64url"),
    });
    expect(wrongVerifier.status).toBe(400);

    const valid = await exchangeCode(h, {
      code: registration.code,
      verifier: registration.verifier,
    });
    expect(valid.status).toBe(200);

    const replay = await exchangeCode(h, {
      code: registration.code,
      verifier: registration.verifier,
    });
    expect(replay.status).toBe(400);

    const evilOrigin = "http://evil.example";
    const unallowed = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: `${evilOrigin}/callback`,
      code_challenge: pkcePair().challenge,
    }, { origin: evilOrigin });
    expect(unallowed.status).toBe(400);

    const mismatch = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
    }, { origin: evilOrigin });
    expect(mismatch.status).toBe(403);

    const wrongClient = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: "not-the-client",
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
    }, { origin: RP_ORIGIN });
    expect(wrongClient.status).toBe(401);
  });

  it("performs RP-driven GDPR erasure of user and cascading credentials", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const claims = await exchangeAndVerify(h, registration.code, registration.verifier);
    const userBefore = await listUsers(h.db);
    expect(userBefore).toHaveLength(1);
    expect(await listCredentialsForUser(h.db, userBefore[0]!.id)).toHaveLength(1);

    // RP client credentials no longer authorize operator erasure.
    const unauthorized = await jsonRequest(
      h.app,
      `/v1/users/${claims.sub}`,
      { client_id: h.env.CLIENT_ID, client_secret: h.env.CLIENT_SECRET },
      { method: "DELETE" },
    );
    expect(unauthorized.status).toBe(401);

    const erased = await jsonRequest(
      h.app,
      `/v1/users/${claims.sub}`,
      {},
      { method: "DELETE", headers: { authorization: operatorAuth(h) } },
    );
    expect(erased.status).toBe(200);
    expect(await listUsers(h.db)).toHaveLength(0);
    expect((await h.db.get<{ count: number }>("SELECT count(*) AS count FROM webauthn_credentials"))?.count).toBe(0);
    expect((await h.db.get<{ count: number }>("SELECT count(*) AS count FROM recovery_codes"))?.count).toBe(0);

    const second = await jsonRequest(
      h.app,
      `/v1/users/${claims.sub}`,
      {},
      { method: "DELETE", headers: { authorization: operatorAuth(h) } },
    );
    expect(second.status).toBe(404);
  });

  it("supports HTTP Basic and form-urlencoded token exchange", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const basic = Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64");
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: registration.code,
      redirect_uri: REDIRECT_URI,
      code_verifier: registration.verifier,
    });
    const res = await h.app.request("http://test.local/v1/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${basic}`,
      },
      body: form,
    });
    expect(res.status).toBe(200);
    const body = await res.json() as { id_token: string };
    const claims = await verifyIdToken(h, body.id_token);
    expect(claims.sub).toBeTruthy();
  });

  it("adds a second passkey via the passkey-gated ceremony without touching recovery codes", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const claims = await exchangeAndVerify(h, registration.code, registration.verifier);

    const added = await addPasskey(h, registration.credentialId, undefined, "Work laptop");
    const [user] = await listUsers(h.db);
    const creds = await listCredentialsForUser(h.db, user!.id);
    expect(creds).toHaveLength(2);
    expect(creds.find((row) => row.device_name === "Work laptop")?.credential_id).toBe(
      added.credentialId,
    );
    // Recovery codes are untouched by credential-add (still 10 active).
    expect(await countActiveRecoveryCodesForUser(h.db, user!.id)).toBe(10);

    // The new credential signs in on the same pairwise sub.
    const login = await signInPasskey(h, added.credentialId);
    const loginClaims = await exchangeAndVerify(h, login.code, login.verifier);
    expect(loginClaims.sub).toBe(claims.sub);
    // The original credential still works too.
    const first = await signInPasskey(h, registration.credentialId);
    expect((await exchangeAndVerify(h, first.code, first.verifier)).sub).toBe(claims.sub);
  });

  it("rejects add-credential assertions for unknown passkeys and stale bindTokens", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);

    const init = await jsonRequest(h.app, "/v1/inline/credentials/add/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
    }, { origin: RP_ORIGIN });
    expect(init.status).toBe(201);
    const initBody = await init.json() as { requestId: string; bindToken: string };

    const unknown = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: randomBytes(16).toString("base64url") },
    }, { origin: RP_ORIGIN });
    expect(unknown.status).toBe(400);

    const assert = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: registration.credentialId, rawId: registration.credentialId },
    }, { origin: RP_ORIGIN });
    expect(assert.status).toBe(200);

    // The assert-phase bindToken is rotated; replaying it must fail.
    const stale = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: randomBytes(16).toString("base64url"), rawId: "x" },
    }, { origin: RP_ORIGIN });
    expect(stale.status).toBe(403);
  });

  it("lists and revokes credentials server-to-server, protecting the last credential", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const claims = await exchangeAndVerify(h, registration.code, registration.verifier);
    const added = await addPasskey(h, registration.credentialId, undefined, "Phone");
    await signInPasskey(h, added.credentialId);

    const unauthenticated = await h.app.request(
      `http://test.local/v1/users/${claims.sub}/credentials`,
    );
    expect(unauthenticated.status).toBe(401);
    const wrongSecret = await h.app.request(
      `http://test.local/v1/users/${claims.sub}/credentials`,
      { headers: { authorization: `Basic ${Buffer.from(`${h.env.CLIENT_ID}:nope-nope-nope`).toString("base64")}` } },
    );
    expect(wrongSecret.status).toBe(401);

    const list = await h.app.request(`http://test.local/v1/users/${claims.sub}/credentials`, {
      headers: { authorization: operatorAuth(h) },
    });
    expect(list.status).toBe(200);
    const listBody = await list.json() as {
      sub: string;
      credentials: {
        credentialId: string;
        deviceName: string | null;
        createdAt: number;
        lastUsedAt: number | null;
      }[];
    };
    expect(listBody.sub).toBe(claims.sub);
    expect(listBody.credentials).toHaveLength(2);
    const phone = listBody.credentials.find((row) => row.credentialId === added.credentialId);
    expect(phone?.deviceName).toBe("Phone");
    expect(phone?.lastUsedAt).not.toBeNull();
    expect(JSON.stringify(listBody)).not.toContain("public_key");
    expect(JSON.stringify(listBody)).not.toContain("publicKey");

    const missing = await h.app.request(
      `http://test.local/v1/users/${claims.sub}/credentials/no-such-credential`,
      { method: "DELETE", headers: { authorization: operatorAuth(h) } },
    );
    expect(missing.status).toBe(404);

    const revoked = await h.app.request(
      `http://test.local/v1/users/${claims.sub}/credentials/${added.credentialId}`,
      { method: "DELETE", headers: { authorization: operatorAuth(h) } },
    );
    expect(revoked.status).toBe(200);
    const revokedBody = await revoked.json() as { ok: boolean; remainingCredentials: number };
    expect(revokedBody.remainingCredentials).toBe(1);

    // The revoked credential can no longer authenticate.
    const deadInit = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
    }, { origin: RP_ORIGIN });
    const deadBody = await deadInit.json() as { requestId: string; bindToken: string };
    const dead = await jsonRequest(h.app, "/v1/inline/auth/verify", {
      requestId: deadBody.requestId,
      bindToken: deadBody.bindToken,
      response: { id: added.credentialId, rawId: added.credentialId },
    }, { origin: RP_ORIGIN });
    expect(dead.status).toBe(400);

    // The last remaining credential is protected.
    const last = await h.app.request(
      `http://test.local/v1/users/${claims.sub}/credentials/${registration.credentialId}`,
      { method: "DELETE", headers: { authorization: operatorAuth(h) } },
    );
    expect(last.status).toBe(409);
    expect(((await last.json()) as { error: { code: string } }).error.code).toBe("last_credential");
  });

  it("lets the operator revoke the last passkey only when another sign-in method remains", async () => {
    const h = await createTestHarness({ EMAIL_AUTH_ENABLED: true });
    const registration = await registerPasskey(h);
    const claims = await exchangeAndVerify(h, registration.code, registration.verifier);
    const [user] = await listUsers(h.db);
    const path = `http://test.local/v1/users/${claims.sub}/credentials/${registration.credentialId}`;
    const init = { method: "DELETE", headers: { authorization: operatorAuth(h) } };

    // Unverified email is not a sign-in method — the guard still applies.
    await updateUserEmail(h.db, user!.id, "person@example.com", null);
    const unverified = await h.app.request(path, init);
    expect(unverified.status).toBe(409);
    expect(((await unverified.json()) as { error: { code: string } }).error.code).toBe(
      "last_credential",
    );

    // A verified email enables email OTP sign-in, so the last passkey can go.
    await updateUserEmail(h.db, user!.id, "person@example.com", Date.now());
    const revoked = await h.app.request(path, init);
    expect(revoked.status).toBe(200);
    expect(((await revoked.json()) as { remainingCredentials: number }).remainingCredentials).toBe(0);
    expect(await listCredentialsForUser(h.db, user!.id)).toHaveLength(0);
  });

  it("recovery revokes prior credentials by default and honors revoke_existing=false", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const second = await addPasskey(h, registration.credentialId);

    const recovery = await recoverPasskey(h, registration.recoveryCodes[0]!);
    const [user] = await listUsers(h.db);
    const creds = await listCredentialsForUser(h.db, user!.id);
    expect(creds).toHaveLength(1);
    expect(creds[0]!.credential_id).toBe(recovery.credentialId);

    // Neither old credential can sign in after default recovery.
    for (const oldCredential of [registration.credentialId, second.credentialId]) {
      const init = await jsonRequest(h.app, "/v1/inline/auth/options", {
        client_id: h.env.CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      }, { origin: RP_ORIGIN });
      const initBody = await init.json() as { requestId: string; bindToken: string };
      const dead = await jsonRequest(h.app, "/v1/inline/auth/verify", {
        requestId: initBody.requestId,
        bindToken: initBody.bindToken,
        response: { id: oldCredential, rawId: oldCredential },
      }, { origin: RP_ORIGIN });
      expect(dead.status).toBe(400);
    }

    // Opting out keeps the account's other passkeys.
    const h2 = await createTestHarness();
    const reg2 = await registerPasskey(h2);
    const { challenge } = pkcePair();
    const init = await jsonRequest(h2.app, "/v1/inline/recover/options", {
      client_id: h2.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: challenge,
      recovery_code: reg2.recoveryCodes[0]!,
      revoke_existing: false,
    }, { origin: RP_ORIGIN });
    expect(init.status).toBe(201);
    const initBody = await init.json() as { requestId: string; bindToken: string };
    const newCredentialId = randomBytes(16).toString("base64url");
    const verify = await jsonRequest(h2.app, "/v1/inline/recover/verify", {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: newCredentialId, rawId: newCredentialId },
    }, { origin: RP_ORIGIN });
    expect(verify.status).toBe(200);
    const [user2] = await listUsers(h2.db);
    expect(await listCredentialsForUser(h2.db, user2!.id)).toHaveLength(2);
  });

  it("closed mode rejects registration options and verify while sign-in, recovery, and credential-add still work", async () => {
    const open = await createTestHarness();
    const registration = await registerPasskey(open);
    const pending = await startRegistration(open);
    expect(pending.response.status).toBe(201);

    const closedEnv = envSchema.parse({ ...open.env, REGISTRATION_MODE: "closed" });
    const closedApp = buildApp({ env: closedEnv, db: open.db }, { rateLimiter: false });
    const closed: TestHarness = { app: closedApp, db: open.db, env: closedEnv };

    const options = await startRegistration(closed);
    expect(options.response.status).toBe(403);
    expect(options.body.error?.code).toBe("registration_closed");

    const verify = await verifyRegistration(
      closed,
      pending,
      randomBytes(16).toString("base64url"),
    );
    expect(verify.status).toBe(403);
    expect(((await verify.json()) as { error: { code: string } }).error.code).toBe(
      "registration_closed",
    );

    const login = await signInPasskey(closed, registration.credentialId);
    expect(login.ok).toBe(true);
    const recovery = await recoverPasskey(closed, registration.recoveryCodes[0]!);
    expect(recovery.ok).toBe(true);
    const added = await addPasskey(closed, recovery.credentialId);
    expect(added.ok).toBe(true);
  });

  it("invite mode mints, lists, consumes, and rejects reuse of single-use invites", async () => {
    const h = await createTestHarness({ REGISTRATION_MODE: "invite" });

    const missing = await startRegistration(h);
    expect(missing.response.status).toBe(403);
    expect(missing.body.error?.code).toBe("invite_required");

    const invalid = await startRegistration(h, "pki_not-a-real-invite");
    expect(invalid.response.status).toBe(403);
    expect(invalid.body.error?.code).toBe("invalid_invite");

    const unauthorized = await jsonRequest(h.app, "/v1/invites", {
      client_id: h.env.CLIENT_ID,
      client_secret: "wrong-client-secret",
    });
    expect(unauthorized.status).toBe(401);

    const before = Date.now();
    const invite = await mintInvite(h, { label: "launch cohort", expiresInSeconds: 3600 });
    expect(invite.inviteToken).toMatch(/^pki_[A-Za-z0-9_-]+$/);
    expect(invite.expiresAt).toBeGreaterThan(before + 3500 * 1000);
    expect(invite.expiresAt).toBeLessThanOrEqual(before + 3600 * 1000 + 1000);

    const list = await h.app.request("http://test.local/v1/invites", {
      headers: { authorization: operatorAuth(h) },
    });
    expect(list.status).toBe(200);
    const listBody = await list.json() as {
      invites: {
        inviteId: string;
        label: string | null;
        status: string;
        consumedAt: number | null;
      }[];
    };
    expect(listBody.invites).toHaveLength(1);
    expect(listBody.invites[0]).toMatchObject({
      inviteId: invite.inviteId,
      label: "launch cohort",
      status: "active",
      consumedAt: null,
    });
    const serializedList = JSON.stringify(listBody);
    expect(serializedList).not.toContain(invite.inviteToken);
    expect(serializedList).not.toContain("token_hash");
    expect(serializedList).not.toContain("tokenHash");

    const registration = await registerPasskey(
      h,
      randomBytes(16).toString("base64url"),
      invite.inviteToken,
    );
    expect(registration.recoveryCodes).toHaveLength(10);
    const [user] = await listUsers(h.db);
    const row = await getRegistrationInviteById(h.db, invite.inviteId);
    expect(row?.consumed_at).not.toBeNull();
    expect(row?.consumed_by_user_id).toBe(user!.id);

    const consumedList = await h.app.request("http://test.local/v1/invites", {
      headers: { authorization: operatorAuth(h) },
    });
    const consumedBody = await consumedList.json() as {
      invites: { inviteId: string; status: string; consumedAt: number | null }[];
    };
    expect(consumedBody.invites.find((row) => row.inviteId === invite.inviteId)).toMatchObject({
      status: "consumed",
    });

    const camelInvite = await mintInvite(h, { label: "camelCase sdk shape" });
    const camelInit = await jsonRequest(h.app, "/v1/inline/register/options", {
      clientId: h.env.CLIENT_ID,
      redirectUri: REDIRECT_URI,
      codeChallenge: pkcePair().challenge,
      inviteToken: camelInvite.inviteToken,
    }, { origin: RP_ORIGIN });
    expect(camelInit.status).toBe(201);

    const reused = await startRegistration(h, invite.inviteToken);
    expect(reused.response.status).toBe(403);
    expect(reused.body.error?.code).toBe("invalid_invite");

    const revokeConsumed = await h.app.request(`http://test.local/v1/invites/${invite.inviteId}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(revokeConsumed.status).toBe(409);
  });

  it("rejects expired invites and revokes unused invites even after options were issued", async () => {
    const h = await createTestHarness({ REGISTRATION_MODE: "invite" });
    const revoked = await mintInvite(h, { label: "revoke me" });
    const started = await startRegistration(h, revoked.inviteToken);
    expect(started.response.status).toBe(201);

    const revoke = await h.app.request(`http://test.local/v1/invites/${revoked.inviteId}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(revoke.status).toBe(200);

    const verify = await verifyRegistration(
      h,
      started,
      randomBytes(16).toString("base64url"),
    );
    expect(verify.status).toBe(403);
    expect(((await verify.json()) as { error: { code: string } }).error.code).toBe("invalid_invite");

    const afterRevoke = await startRegistration(h, revoked.inviteToken);
    expect(afterRevoke.response.status).toBe(403);
    expect(afterRevoke.body.error?.code).toBe("invalid_invite");

    const expired = await mintInvite(h, { label: "expired" });
    await h.db.run(
      "UPDATE registration_invites SET expires_at = ? WHERE id = ?",
      Date.now() - 1,
      expired.inviteId,
    );
    const expiredAttempt = await startRegistration(h, expired.inviteToken);
    expect(expiredAttempt.response.status).toBe(403);
    expect(expiredAttempt.body.error?.code).toBe("invalid_invite");

    const secondRevoke = await h.app.request(`http://test.local/v1/invites/${revoked.inviteId}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(secondRevoke.status).toBe(404);
  });

  it("allows only one winner when concurrent registrations consume the same invite", async () => {
    const h = await createTestHarness({ REGISTRATION_MODE: "invite" });
    const invite = await mintInvite(h);
    const first = await startRegistration(h, invite.inviteToken);
    const second = await startRegistration(h, invite.inviteToken);
    expect(first.response.status).toBe(201);
    expect(second.response.status).toBe(201);

    const [a, b] = await Promise.all([
      verifyRegistration(h, first, randomBytes(16).toString("base64url")),
      verifyRegistration(h, second, randomBytes(16).toString("base64url")),
    ]);
    expect([a.status, b.status].sort()).toEqual([201, 403]);
    const loser = a.status === 403 ? a : b;
    expect(((await loser.json()) as { error: { code: string } }).error.code).toBe("invalid_invite");

    const row = await getRegistrationInviteById(h.db, invite.inviteId);
    expect(row?.consumed_at).not.toBeNull();
    const credentials = await h.db.all<{ user_id: string }>(
      "SELECT user_id FROM webauthn_credentials",
    );
    expect(credentials).toHaveLength(1);
    expect(row?.consumed_by_user_id).toBe(credentials[0]!.user_id);
  });
});
