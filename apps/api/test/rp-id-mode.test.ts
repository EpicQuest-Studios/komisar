import { beforeEach, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { listUsers } from "@komisar/db";
import { pairwiseSubForUser } from "../src/lib/user-resolution.js";
import { createTestHarness, jsonRequest, pkcePair, type TestHarness } from "./helpers.js";

const counters = vi.hoisted(() => new Map<string, number>());
const verifyCalls = vi.hoisted(() => ({
  registration: [] as { expectedRPID: unknown; expectedOrigin: unknown }[],
  authentication: [] as { expectedRPID: unknown; expectedOrigin: unknown }[],
}));

vi.mock("@simplewebauthn/server", async (importOriginal) => {
  const mod = await importOriginal<typeof import("@simplewebauthn/server")>();
  return {
    ...mod,
    verifyRegistrationResponse: vi.fn(async (opts: {
      response: { id: string };
      expectedRPID?: unknown;
      expectedOrigin?: unknown;
    }) => {
      verifyCalls.registration.push({
        expectedRPID: opts.expectedRPID,
        expectedOrigin: opts.expectedOrigin,
      });
      return {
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
      };
    }),
    verifyAuthenticationResponse: vi.fn(async (opts: {
      response: { id: string };
      expectedRPID?: unknown;
      expectedOrigin?: unknown;
    }) => {
      verifyCalls.authentication.push({
        expectedRPID: opts.expectedRPID,
        expectedOrigin: opts.expectedOrigin,
      });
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

const APP_ORIGIN = "https://app.example.com";
const ACME_ORIGIN = "https://acme.example.com";
const PARENT_ORIGIN = "https://example.com";
const EVIL_ORIGIN = "https://evil.com";
const CONFIGURED_ALLOWED_ORIGINS = [
  APP_ORIGIN,
  ACME_ORIGIN,
  PARENT_ORIGIN,
  EVIL_ORIGIN,
].join(",");

beforeEach(() => {
  counters.clear();
  verifyCalls.registration.length = 0;
  verifyCalls.authentication.length = 0;
});

function configuredHarness() {
  return createTestHarness({
    RP_ID: "example.com",
    RP_ID_MODE: "configured",
    ALLOWED_ORIGINS: CONFIGURED_ALLOWED_ORIGINS,
  });
}

async function startRegistration(h: TestHarness, origin: string) {
  const { verifier, challenge } = pkcePair();
  const response = await jsonRequest(h.app, "/v1/inline/register/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: `${origin}/callback`,
    code_challenge: challenge,
  }, { origin });
  const body = await response.json() as Record<string, unknown>;
  return { response, body, verifier };
}

async function registerPasskey(
  h: TestHarness,
  origin: string,
  credentialId = randomBytes(16).toString("base64url"),
) {
  const start = await startRegistration(h, origin);
  expect(start.response.status).toBe(201);
  const verify = await jsonRequest(h.app, "/v1/inline/register/verify", {
    requestId: start.body.requestId,
    bindToken: start.body.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin });
  expect(verify.status).toBe(201);
  const body = await verify.json() as { code: string; recoveryCodes: string[] };
  return { ...start, verifyBody: body, credentialId };
}

async function signInPasskey(h: TestHarness, origin: string, credentialId: string) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/auth/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: `${origin}/callback`,
    code_challenge: challenge,
  }, { origin });
  const initBody = await init.json() as Record<string, unknown>;
  if (init.status !== 200) return { init, initBody, verifier };

  const verify = await jsonRequest(h.app, "/v1/inline/auth/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin });
  return { init, initBody, verify, verifier };
}

async function recoverPasskey(
  h: TestHarness,
  origin: string,
  recoveryCode: string,
  credentialId = randomBytes(16).toString("base64url"),
) {
  const { verifier, challenge } = pkcePair();
  const init = await jsonRequest(h.app, "/v1/inline/recover/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: `${origin}/callback`,
    code_challenge: challenge,
    recovery_code: recoveryCode,
  }, { origin });
  expect(init.status).toBe(201);
  const initBody = await init.json() as Record<string, unknown>;
  const verify = await jsonRequest(h.app, "/v1/inline/recover/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: credentialId, rawId: credentialId },
  }, { origin });
  expect(verify.status).toBe(200);
  return { initBody, verify, credentialId, verifier };
}

async function addPasskey(
  h: TestHarness,
  origin: string,
  existingCredentialId: string,
  newCredentialId = randomBytes(16).toString("base64url"),
) {
  const init = await jsonRequest(h.app, "/v1/inline/credentials/add/options", {
    client_id: h.env.CLIENT_ID,
    redirect_uri: `${origin}/callback`,
    code_challenge: pkcePair().challenge,
  }, { origin });
  expect(init.status).toBe(201);
  const initBody = await init.json() as Record<string, unknown>;

  const assertPhase = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: initBody.bindToken,
    response: { id: existingCredentialId, rawId: existingCredentialId },
  }, { origin });
  expect(assertPhase.status).toBe(200);
  const assertBody = await assertPhase.json() as Record<string, unknown>;

  const createPhase = await jsonRequest(h.app, "/v1/inline/credentials/add/verify", {
    requestId: initBody.requestId,
    bindToken: assertBody.bindToken,
    response: { id: newCredentialId, rawId: newCredentialId },
  }, { origin });
  expect(createPhase.status).toBe(200);
  return { initBody, assertBody, createPhase, newCredentialId };
}

const registrationRpId = (body: Record<string, unknown>) =>
  (body.options as { rp?: { id?: string } } | undefined)?.rp?.id;
const authenticationRpId = (body: Record<string, unknown>) =>
  (body.options as { rpId?: string } | undefined)?.rpId;

describe("RP_ID_MODE", () => {
  it("preserves per-origin rpId behavior in the default origin mode", async () => {
    const h = await createTestHarness({
      RP_ID: "example.com",
      RP_ID_MODE: "origin",
      ALLOWED_ORIGINS: `${APP_ORIGIN},${ACME_ORIGIN}`,
    });

    const registration = await registerPasskey(h, APP_ORIGIN);
    expect(registrationRpId(registration.body)).toBe("app.example.com");
    expect(verifyCalls.registration.at(-1)).toMatchObject({
      expectedRPID: "app.example.com",
      expectedOrigin: APP_ORIGIN,
    });

    const login = await signInPasskey(h, ACME_ORIGIN, registration.credentialId);
    expect(login.init.status).toBe(200);
    expect(authenticationRpId(login.initBody)).toBe("acme.example.com");
    expect(login.verify?.status).toBe(200);
    expect(verifyCalls.authentication.at(-1)).toMatchObject({
      expectedRPID: "acme.example.com",
      expectedOrigin: ACME_ORIGIN,
    });
    await h.db.close();
  });

  it("uses the configured parent rpId for registration on one subdomain and sign-in on another", async () => {
    const h = await configuredHarness();
    const registration = await registerPasskey(h, APP_ORIGIN);
    expect(registrationRpId(registration.body)).toBe("example.com");
    expect(verifyCalls.registration.at(-1)).toMatchObject({
      expectedRPID: "example.com",
      expectedOrigin: APP_ORIGIN,
    });

    const [user] = await listUsers(h.db);
    expect(user?.pairwise_sub).toBe(pairwiseSubForUser(h, user!.id));

    const login = await signInPasskey(h, ACME_ORIGIN, registration.credentialId);
    expect(login.init.status).toBe(200);
    expect(authenticationRpId(login.initBody)).toBe("example.com");
    expect(login.verify?.status).toBe(200);
    expect(verifyCalls.authentication.at(-1)).toMatchObject({
      expectedRPID: "example.com",
      expectedOrigin: ACME_ORIGIN,
    });

    const parent = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: `${PARENT_ORIGIN}/callback`,
      code_challenge: pkcePair().challenge,
    }, { origin: PARENT_ORIGIN });
    expect(parent.status).toBe(200);

    const discovery = await (await h.app.request("http://test.local/.well-known/openid-configuration")).json() as Record<string, unknown>;
    expect(discovery.rp_id_mode).toBe("configured");
    await h.db.close();
  });

  it("rejects allowlisted hosts outside the configured parent domain", async () => {
    const h = await configuredHarness();
    const evil = await jsonRequest(h.app, "/v1/inline/auth/options", {
      client_id: h.env.CLIENT_ID,
      redirect_uri: `${EVIL_ORIGIN}/callback`,
      code_challenge: pkcePair().challenge,
    }, { origin: EVIL_ORIGIN });

    expect(evil.status).toBe(400);
    expect(((await evil.json()) as { error: { code: string } }).error.code).toBe(
      "invalid_redirect_uri",
    );
    await h.db.close();
  });

  it("uses the configured parent rpId through recovery and passkey-gated credential-add verify steps", async () => {
    const h = await configuredHarness();
    const registration = await registerPasskey(h, APP_ORIGIN);

    verifyCalls.registration.length = 0;
    const recovery = await recoverPasskey(
      h,
      ACME_ORIGIN,
      registration.verifyBody.recoveryCodes[0]!,
    );
    expect((recovery.initBody.options as { rp?: { id?: string } }).rp?.id).toBe("example.com");
    expect(verifyCalls.registration.at(-1)).toMatchObject({
      expectedRPID: "example.com",
      expectedOrigin: ACME_ORIGIN,
    });

    verifyCalls.registration.length = 0;
    verifyCalls.authentication.length = 0;
    await addPasskey(h, APP_ORIGIN, recovery.credentialId);
    expect(verifyCalls.authentication.at(-1)).toMatchObject({
      expectedRPID: "example.com",
      expectedOrigin: APP_ORIGIN,
    });
    expect(verifyCalls.registration.at(-1)).toMatchObject({
      expectedRPID: "example.com",
      expectedOrigin: APP_ORIGIN,
    });
    await h.db.close();
  });
});
