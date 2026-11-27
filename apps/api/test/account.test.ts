import { describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import {
  assignGroupToUser,
  assignRoleToUser,
  countActiveRecoveryCodesForUser,
  insertEmailVerification,
  insertGroup,
  insertRole,
  listCredentialsForUser,
  listUsers,
  updateUserEmail,
  upsertPasswordCredential,
} from "@komisar/db";
import { hashPassword, sha256, signAssertion, uuidv7 } from "@komisar/crypto";
import { loadSigningKey } from "../src/lib/jwks.js";
import { createTestHarness, jsonRequest, pkcePair, type TestHarness } from "./helpers.js";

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

async function registerPasskey(
  h: TestHarness,
  credentialId = randomBytes(16).toString("base64url"),
) {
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
  const body = await verify.json() as { code: string; recoveryCodes: string[] };
  return { credentialId, code: body.code, recoveryCodes: body.recoveryCodes, verifier };
}

async function addPasskey(
  h: TestHarness,
  existingCredentialId: string,
  newCredentialId = randomBytes(16).toString("base64url"),
) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/credentials/add/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
  }, { origin: RP_ORIGIN });
  expect(init.status).toBe(201);
  const initBody = await init.json() as { requestId: string; bindToken: string };
  const assert = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: existingCredentialId, rawId: existingCredentialId },
  }, { origin: RP_ORIGIN });
  expect(assert.status).toBe(200);
  const assertBody = await assert.json() as { bindToken: string };
  const verify = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: assertBody.bindToken,
    response: { id: newCredentialId, rawId: newCredentialId },
  }, { origin: RP_ORIGIN });
  expect(verify.status).toBe(200);
  return { credentialId: newCredentialId, verifier };
}

async function signInPasskey(h: TestHarness, credentialId: string) {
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

async function exchangeForIdToken(
  h: TestHarness,
  input: { code: string; verifier: string },
): Promise<string> {
  const res = await jsonRequest(h.app, "/v1/token", {
    grant_type: "authorization_code",
    code: input.code,
    client_id: h.env.CLIENT_ID,
    client_secret: h.env.CLIENT_SECRET,
    redirect_uri: REDIRECT_URI,
    code_verifier: input.verifier,
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as { id_token: string }).id_token;
}

async function freshTokenFor(h: TestHarness, credentialId: string): Promise<string> {
  const login = await signInPasskey(h, credentialId);
  return exchangeForIdToken(h, login);
}

/** Mints a syntactically valid id_token with a controlled auth_time age. */
async function mintToken(
  h: TestHarness,
  input: { sub: string; authAgeSeconds?: number },
): Promise<string> {
  const key = await loadSigningKey(h.db, h.env.JWKS_ENCRYPTION_KEY);
  expect(key).toBeTruthy();
  return signAssertion(key!, {
    iss: h.env.API_ORIGIN,
    aud: h.env.CLIENT_ID,
    sub: input.sub,
    jti: uuidv7(),
    acr: "urn:komisar:acr:passkey",
    authRequestId: uuidv7(),
    authTime: Math.floor(Date.now() / 1000) - (input.authAgeSeconds ?? 0),
  });
}

function accountRequest(
  h: TestHarness,
  method: "GET" | "POST" | "DELETE",
  path: string,
  token?: string,
) {
  return h.app.request(`http://test.local${path}`, {
    method,
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });
}

const claimsOf = (idToken: string) =>
  JSON.parse(Buffer.from(idToken.split(".")[1]!, "base64url").toString("utf8")) as {
    sub: string;
    auth_time: number;
  };

async function auditRows(h: TestHarness, action: string) {
  return h.db.all<{ actor: string; target: string | null }>(
    "SELECT actor, target FROM audit_events WHERE action = ?",
    action,
  );
}

describe("user-scoped self-service account management", () => {
  it("rejects missing, malformed, operator, tampered, and unknown-sub tokens with 401", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const idToken = await exchangeForIdToken(h, registration);

    for (const request of [
      accountRequest(h, "GET", "/v1/inline/account/credentials"),
      accountRequest(h, "GET", "/v1/inline/account/credentials", h.env.OPERATOR_TOKEN),
      accountRequest(h, "GET", "/v1/inline/account/credentials", "not-a-jwt"),
      accountRequest(
        h,
        "GET",
        "/v1/inline/account/credentials",
        `${idToken.slice(0, -2)}xx`,
      ),
      accountRequest(
        h,
        "GET",
        "/v1/inline/account/credentials",
        await mintToken(h, { sub: "never-registered" }),
      ),
      h.app.request("http://test.local/v1/inline/account/credentials", {
        headers: {
          authorization: `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`,
        },
      }),
      accountRequest(h, "DELETE", "/v1/inline/account", undefined),
    ]) {
      const res = await request;
      expect(res.status).toBe(401);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("unauthorized");
    }

    await h.db.close();
  });

  it("lists the token subject's own credentials and account metadata", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const added = await addPasskey(h, registration.credentialId);
    const idToken = await freshTokenFor(h, added.credentialId);
    const sub = claimsOf(idToken).sub;

    const res = await accountRequest(h, "GET", "/v1/inline/account/credentials", idToken);
    expect(res.status).toBe(200);
    const body = await res.json() as {
      sub: string;
      username: string | null;
      email: string | null;
      emailVerified: boolean;
      hasPassword: boolean;
      credentials: {
        credentialId: string;
        deviceName: string | null;
        transports: string[];
        createdAt: number;
        lastUsedAt: number | null;
      }[];
    };
    expect(body.sub).toBe(sub);
    expect(body.username).toBeNull();
    expect(body.email).toBeNull();
    expect(body.emailVerified).toBe(false);
    expect(body.hasPassword).toBe(false);
    expect(body.credentials.map((row) => row.credentialId).sort()).toEqual(
      [registration.credentialId, added.credentialId].sort(),
    );
    expect(JSON.stringify(body)).not.toContain("public_key");
    expect(JSON.stringify(body)).not.toContain("publicKey");
    await h.db.close();
  });

  it("revokes an own passkey with a fresh token, audits it, and blocks the credential", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const added = await addPasskey(h, registration.credentialId);
    const idToken = await freshTokenFor(h, registration.credentialId);
    const sub = claimsOf(idToken).sub;

    const revoked = await accountRequest(
      h,
      "DELETE",
      `/v1/inline/account/credentials/${added.credentialId}`,
      idToken,
    );
    expect(revoked.status).toBe(200);
    expect(((await revoked.json()) as { remainingCredentials: number }).remainingCredentials).toBe(1);

    const audits = await auditRows(h, "credential.revoked");
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ actor: `user:${sub}`, target: sub });

    // The revoked passkey can no longer authenticate.
    const init = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
    }, { origin: RP_ORIGIN });
    const initBody = await init.json() as { requestId: string; bindToken: string };
    const dead = await jsonRequest(h.app, "/v1/inline/auth/verify", {
      requestId: initBody.requestId,
      bindToken: initBody.bindToken,
      response: { id: added.credentialId, rawId: added.credentialId },
    }, { origin: RP_ORIGIN });
    expect(dead.status).toBe(400);
    await h.db.close();
  });

  it("returns 404 for unknown and cross-account credential ids", async () => {
    const h = await createTestHarness();
    const first = await registerPasskey(h);
    const second = await registerPasskey(h);
    const idToken = await freshTokenFor(h, first.credentialId);

    for (const credentialId of ["no-such-credential", second.credentialId]) {
      const res = await accountRequest(
        h,
        "DELETE",
        `/v1/inline/account/credentials/${credentialId}`,
        idToken,
      );
      expect(res.status).toBe(404);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("not_found");
    }
    const [user] = await listUsers(h.db);
    expect(user).toBeTruthy();
    const other = (await listUsers(h.db)).find((row) => row.id !== user!.id);
    expect(await listCredentialsForUser(h.db, other!.id)).toHaveLength(1);
    await h.db.close();
  });

  it("enforces the last_credential guard unless a password credential exists", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const idToken = await freshTokenFor(h, registration.credentialId);

    const blocked = await accountRequest(
      h,
      "DELETE",
      `/v1/inline/account/credentials/${registration.credentialId}`,
      idToken,
    );
    expect(blocked.status).toBe(409);
    expect(((await blocked.json()) as { error: { code: string } }).error.code).toBe(
      "last_credential",
    );

    const [user] = await listUsers(h.db);
    await upsertPasswordCredential(h.db, {
      id: uuidv7(),
      userId: user!.id,
      passwordHash: await hashPassword("not-the-real-password"),
    });

    const allowed = await accountRequest(
      h,
      "DELETE",
      `/v1/inline/account/credentials/${registration.credentialId}`,
      await freshTokenFor(h, registration.credentialId),
    );
    expect(allowed.status).toBe(200);
    expect(((await allowed.json()) as { remainingCredentials: number }).remainingCredentials).toBe(0);
    await h.db.close();
  });

  it("permits revoking the last passkey when a verified email OTP sign-in remains", async () => {
    const h = await createTestHarness({ EMAIL_AUTH_ENABLED: true });
    const registration = await registerPasskey(h);
    const [user] = await listUsers(h.db);
    expect(
      await updateUserEmail(h.db, user!.id, "person@example.com", Date.now()),
    ).toBe(true);

    const allowed = await accountRequest(
      h,
      "DELETE",
      `/v1/inline/account/credentials/${registration.credentialId}`,
      await freshTokenFor(h, registration.credentialId),
    );
    expect(allowed.status).toBe(200);
    expect(((await allowed.json()) as { remainingCredentials: number }).remainingCredentials).toBe(0);
    expect(await listCredentialsForUser(h.db, user!.id)).toHaveLength(0);
    await h.db.close();
  });

  it("keeps the last_credential guard when email auth is off or the email is unverified", async () => {
    // EMAIL_AUTH_ENABLED=false: a verified email is not a sign-in method.
    const disabled = await createTestHarness({ EMAIL_AUTH_ENABLED: false });
    const regA = await registerPasskey(disabled);
    const [userA] = await listUsers(disabled.db);
    await updateUserEmail(disabled.db, userA!.id, "person@example.com", Date.now());
    const blockedA = await accountRequest(
      disabled,
      "DELETE",
      `/v1/inline/account/credentials/${regA.credentialId}`,
      await freshTokenFor(disabled, regA.credentialId),
    );
    expect(blockedA.status).toBe(409);
    expect(((await blockedA.json()) as { error: { code: string } }).error.code).toBe(
      "last_credential",
    );
    await disabled.db.close();

    // EMAIL_AUTH_ENABLED=true but the stored email was never verified.
    const unverified = await createTestHarness({ EMAIL_AUTH_ENABLED: true });
    const regB = await registerPasskey(unverified);
    const [userB] = await listUsers(unverified.db);
    await updateUserEmail(unverified.db, userB!.id, "person@example.com", null);
    const blockedB = await accountRequest(
      unverified,
      "DELETE",
      `/v1/inline/account/credentials/${regB.credentialId}`,
      await freshTokenFor(unverified, regB.credentialId),
    );
    expect(blockedB.status).toBe(409);
    expect(((await blockedB.json()) as { error: { code: string } }).error.code).toBe(
      "last_credential",
    );
    await unverified.db.close();
  });

  it("rotates recovery codes atomically and invalidates the old set", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const idToken = await exchangeForIdToken(h, registration);
    const sub = claimsOf(idToken).sub;

    const rotated = await accountRequest(
      h,
      "POST",
      "/v1/inline/account/recovery-codes/rotate",
      idToken,
    );
    expect(rotated.status).toBe(200);
    const body = await rotated.json() as { recoveryCodes: string[] };
    expect(body.recoveryCodes).toHaveLength(10);
    expect(new Set(body.recoveryCodes).size).toBe(10);
    for (const code of body.recoveryCodes) {
      expect(code).toMatch(/^pkr-[A-Za-z0-9_-]{8}-[A-Za-z0-9_-]{8}$/);
      expect(registration.recoveryCodes).not.toContain(code);
    }

    const [user] = await listUsers(h.db);
    expect(await countActiveRecoveryCodesForUser(h.db, user!.id)).toBe(10);

    // Old codes no longer start a recovery ceremony; a rotated code does.
    const stale = await jsonRequest(h.app, "/v1/inline/recover/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
      recovery_code: registration.recoveryCodes[0],
    }, { origin: RP_ORIGIN });
    expect(stale.status).toBe(400);
    const fresh = await jsonRequest(h.app, "/v1/inline/recover/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_challenge: pkcePair().challenge,
      recovery_code: body.recoveryCodes[0],
    }, { origin: RP_ORIGIN });
    expect(fresh.status).toBe(201);

    const audits = await auditRows(h, "recovery_codes.rotated");
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ actor: `user:${sub}`, target: sub });
    await h.db.close();
  });

  it("rejects stale auth_time with 403 reauth_required on every mutating endpoint", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const added = await addPasskey(h, registration.credentialId);
    const idToken = await exchangeForIdToken(h, registration);
    const sub = claimsOf(idToken).sub;

    // auth_time just past the 900-second window; the token itself is unexpired.
    const stale = await mintToken(h, { sub, authAgeSeconds: 901 });
    for (const request of [
      accountRequest(
        h,
        "DELETE",
        `/v1/inline/account/credentials/${added.credentialId}`,
        stale,
      ),
      accountRequest(h, "POST", "/v1/inline/account/recovery-codes/rotate", stale),
      accountRequest(h, "DELETE", "/v1/inline/account", stale),
    ]) {
      const res = await request;
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe(
        "reauth_required",
      );
    }

    // The read-only inventory still accepts the stale token's valid signature.
    const list = await accountRequest(h, "GET", "/v1/inline/account/credentials", stale);
    expect(list.status).toBe(200);

    // Nothing was mutated while the token was stale.
    const [user] = await listUsers(h.db);
    expect(await listCredentialsForUser(h.db, user!.id)).toHaveLength(2);
    expect(await countActiveRecoveryCodesForUser(h.db, user!.id)).toBe(10);
    await h.db.close();
  });

  it("erases the account and cascades credentials, recovery codes, verifications, and RBAC", async () => {
    const h = await createTestHarness();
    const registration = await registerPasskey(h);
    const idToken = await exchangeForIdToken(h, registration);
    const sub = claimsOf(idToken).sub;
    const [user] = await listUsers(h.db);

    // Attach rows the cascade must remove.
    const roleId = uuidv7();
    const groupId = uuidv7();
    await insertRole(h.db, { id: roleId, name: "auditor" });
    await insertGroup(h.db, { id: groupId, name: "ops" });
    await assignRoleToUser(h.db, user!.id, roleId);
    await assignGroupToUser(h.db, user!.id, groupId);
    await insertEmailVerification(h.db, {
      id: uuidv7(),
      userId: user!.id,
      email: "person@example.com",
      purpose: "verify_email",
      tokenHash: sha256("evt_never-used"),
      expiresAt: Date.now() + 600_000,
    });

    const erased = await accountRequest(h, "DELETE", "/v1/inline/account", idToken);
    expect(erased.status).toBe(200);
    expect((await erased.json()) as { ok: boolean; erased: boolean }).toEqual({
      ok: true,
      erased: true,
    });

    expect(await listUsers(h.db)).toHaveLength(0);
    for (const table of [
      "webauthn_credentials",
      "recovery_codes",
      "user_roles",
      "user_groups",
      "email_verifications",
    ]) {
      expect(
        (await h.db.get<{ count: number }>(`SELECT count(*) AS count FROM ${table}`))?.count,
        table,
      ).toBe(0);
    }

    const audits = await auditRows(h, "user.erased");
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ actor: `user:${sub}`, target: sub });

    // The token's subject no longer resolves, so even the read endpoint is 401.
    const after = await accountRequest(h, "GET", "/v1/inline/account/credentials", idToken);
    expect(after.status).toBe(401);
    await h.db.close();
  });

  it("answers CORS preflights for GET/DELETE on the account surface", async () => {
    const h = await createTestHarness();
    const preflight = await h.app.request("http://test.local/v1/inline/account/credentials", {
      method: "OPTIONS",
      headers: {
        origin: RP_ORIGIN,
        "access-control-request-method": "DELETE",
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe(RP_ORIGIN);
    expect(preflight.headers.get("access-control-allow-methods")).toContain("DELETE");
    expect(preflight.headers.get("access-control-allow-methods")).toContain("GET");
    expect(preflight.headers.get("access-control-allow-headers")).toContain("authorization");

    const disallowed = await h.app.request("http://test.local/v1/inline/account/credentials", {
      method: "OPTIONS",
      headers: { origin: "http://evil.example" },
    });
    expect(disallowed.status).toBe(204);
    expect(disallowed.headers.get("access-control-allow-origin")).toBeNull();
    await h.db.close();
  });
});
