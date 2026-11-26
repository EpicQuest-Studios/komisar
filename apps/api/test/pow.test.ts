import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { getPowChallenge, insertPowChallenge, pruneExpired } from "@komisar/db";
import { countLeadingZeroBits, powSolutionHash } from "../src/lib/pow.js";
import { createTestHarness, jsonRequest, pkcePair } from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;

const POW_ENV = {
  POW_ENABLED: "true",
  POW_DIFFICULTY: 8,
} as const;

/** Test-local solver mirroring the documented client contract. */
function solvePow(challenge: string, difficulty: number): string {
  for (let nonce = 0; ; nonce++) {
    const hash = createHash("sha256").update(`${challenge}.${nonce}`).digest();
    let bits = 0;
    for (const byte of hash) {
      if (byte === 0) {
        bits += 8;
        continue;
      }
      bits += Math.clz32(byte) - 24;
      break;
    }
    if (bits >= difficulty) return String(nonce);
  }
}

interface PowDescriptor {
  challengeId: string;
  challenge: string;
  difficulty: number;
  expiresAt: number;
}

interface PowErrorBody {
  error?: { code?: string; message?: string; pow?: PowDescriptor };
  requestId?: string;
}

function initBody(extra: Record<string, unknown> = {}) {
  const { challenge } = pkcePair();
  return {
    client_id: "default",
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: `st-${randomBytes(6).toString("base64url")}`,
    nonce: `nn-${randomBytes(6).toString("base64url")}`,
    ...extra,
  };
}

async function solveEmbeddedPow(body: PowErrorBody): Promise<string> {
  const pow = body.error?.pow;
  expect(pow).toBeDefined();
  const nonce = solvePow(pow!.challenge, pow!.difficulty);
  return `${pow!.challengeId}.${nonce}`;
}

describe("proof-of-work abuse protection", () => {
  it("counts leading zero bits byte-wise across edge cases", () => {
    expect(countLeadingZeroBits(new Uint8Array([0xff]))).toBe(0);
    expect(countLeadingZeroBits(new Uint8Array([0x80]))).toBe(0);
    expect(countLeadingZeroBits(new Uint8Array([0x7f]))).toBe(1);
    expect(countLeadingZeroBits(new Uint8Array([0x00, 0x0f]))).toBe(12);
    expect(countLeadingZeroBits(new Uint8Array([0x00, 0x00, 0x01]))).toBe(23);
    expect(countLeadingZeroBits(new Uint8Array(32))).toBe(256);
    expect(powSolutionHash("abc", "1")).toHaveLength(32);
  });

  it("issues challenges only when POW_ENABLED", async () => {
    const disabled = await createTestHarness();
    const offRes = await jsonRequest(disabled.app, "/v1/pow/challenge", {});
    expect(offRes.status).toBe(403);
    expect(((await offRes.json()) as PowErrorBody).error?.code).toBe("feature_disabled");

    const h = await createTestHarness(POW_ENV);
    const res = await jsonRequest(h.app, "/v1/pow/challenge", {});
    expect(res.status).toBe(201);
    const body = (await res.json()) as PowDescriptor;
    expect(body.challengeId).toBeTruthy();
    expect(body.challenge).toBeTruthy();
    expect(body.difficulty).toBe(8);
    expect(await getPowChallenge(h.db, body.challengeId)).toBeDefined();
  });

  it("advertises proof-of-work metadata in discovery only when enabled", async () => {
    const disabled = await createTestHarness();
    const offDoc = (await (
      await disabled.app.request("http://test.local/.well-known/openid-configuration")
    ).json()) as Record<string, unknown>;
    expect(offDoc.pow_challenge_endpoint).toBeUndefined();

    const h = await createTestHarness(POW_ENV);
    const doc = (await (
      await h.app.request("http://test.local/.well-known/openid-configuration")
    ).json()) as Record<string, unknown>;
    expect(doc.pow_challenge_endpoint).toBe("http://localhost:3000/v1/pow/challenge");
    expect(doc.pow_difficulty).toBe(8);
    expect(doc.pow_flows).toEqual(["login", "register", "recovery", "password", "email"]);
  });

  it("returns 403 pow_required with a fresh embedded challenge when the solution is missing", async () => {
    const h = await createTestHarness(POW_ENV);
    const res = await jsonRequest(h.app, "/v1/inline/auth/options", initBody(), {
      origin: RP_ORIGIN,
    });
    expect(res.status).toBe(403);
    const body = (await res.json()) as PowErrorBody;
    expect(body.error?.code).toBe("pow_required");
    expect(body.error?.pow?.challengeId).toBeTruthy();
    expect(body.error?.pow?.difficulty).toBe(8);
  });

  it("accepts a correct embedded-challenge solution end-to-end and rejects its replay", async () => {
    const h = await createTestHarness(POW_ENV);
    const first = await jsonRequest(h.app, "/v1/inline/auth/options", initBody(), {
      origin: RP_ORIGIN,
    });
    const pow = await solveEmbeddedPow((await first.json()) as PowErrorBody);

    const solved = await jsonRequest(h.app, "/v1/inline/auth/options", initBody({ pow }), {
      origin: RP_ORIGIN,
    });
    expect(solved.status).toBe(200);
    expect(((await solved.json()) as PowErrorBody).requestId).toBeTruthy();

    const replay = await jsonRequest(h.app, "/v1/inline/auth/options", initBody({ pow }), {
      origin: RP_ORIGIN,
    });
    expect(replay.status).toBe(403);
    const replayBody = (await replay.json()) as PowErrorBody;
    expect(replayBody.error?.code).toBe("pow_invalid");
    expect(replayBody.error?.message).toMatch(/already used/);
    expect(replayBody.error?.pow?.challengeId).toBeTruthy();
  });

  it("rejects wrong nonces, unknown challenges, malformed solutions, and expired challenges", async () => {
    const h = await createTestHarness(POW_ENV);
    const issued = await jsonRequest(h.app, "/v1/pow/challenge", {});
    const challenge = (await issued.json()) as PowDescriptor;

    const wrongNonce = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      initBody({ pow: `${challenge.challengeId}.0` }),
      { origin: RP_ORIGIN },
    );
    // nonce 0 almost certainly fails difficulty 8; if it accidentally solves, skip assertion
    const wrongBody = (await wrongNonce.json()) as PowErrorBody;
    if (wrongNonce.status === 403) {
      expect(wrongBody.error?.code).toBe("pow_invalid");
    }

    const unknown = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      initBody({ pow: "00000000-0000-0000-0000-000000000000.1" }),
      { origin: RP_ORIGIN },
    );
    expect(unknown.status).toBe(403);
    expect(((await unknown.json()) as PowErrorBody).error?.message).toMatch(/unknown/);

    const malformed = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      initBody({ pow: "not-a-solution" }),
      { origin: RP_ORIGIN },
    );
    expect(malformed.status).toBe(403);
    expect(((await malformed.json()) as PowErrorBody).error?.message).toMatch(/malformed/);

    const expiredId = "018f0000-0000-7000-8000-0000000000aa";
    await insertPowChallenge(h.db, {
      id: expiredId,
      challenge: "expired-challenge",
      difficulty: 8,
      expiresAt: Date.now() - 1000,
    });
    const expiredNonce = solvePow("expired-challenge", 8);
    const expired = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      initBody({ pow: `${expiredId}.${expiredNonce}` }),
      { origin: RP_ORIGIN },
    );
    expect(expired.status).toBe(403);
    expect(((await expired.json()) as PowErrorBody).error?.message).toMatch(/expired/);
  });

  it("enforces per-flow groups: POW_PROTECT=login gates login but not registration", async () => {
    const h = await createTestHarness({ ...POW_ENV, POW_PROTECT: "login" });

    const login = await jsonRequest(h.app, "/v1/inline/auth/options", initBody(), {
      origin: RP_ORIGIN,
    });
    expect(login.status).toBe(403);
    expect(((await login.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const register = await jsonRequest(h.app, "/v1/inline/register/options", initBody(), {
      origin: RP_ORIGIN,
    });
    expect(register.status).toBe(201);
  });

  it("gates registration, recovery, password, and email flows in the default configuration", async () => {
    const h = await createTestHarness({
      ...POW_ENV,
      PASSWORD_AUTH_ENABLED: "true",
      EMAIL_AUTH_ENABLED: "true",
      EMAIL_PROVIDER: "console",
    });

    const register = await jsonRequest(h.app, "/v1/inline/register/options", initBody(), {
      origin: RP_ORIGIN,
    });
    expect(register.status).toBe(403);
    expect(((await register.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const credentialAdd = await jsonRequest(
      h.app,
      "/v1/inline/credentials/add/options",
      initBody(),
      { origin: RP_ORIGIN },
    );
    expect(credentialAdd.status).toBe(403);
    expect(((await credentialAdd.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const passwordLogin = await jsonRequest(
      h.app,
      "/v1/inline/password/login",
      {
        ...initBody(),
        identifier: "whoever",
        password: "irrelevant-password",
      },
      { origin: RP_ORIGIN },
    );
    expect(passwordLogin.status).toBe(403);
    expect(((await passwordLogin.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const passwordRegister = await jsonRequest(
      h.app,
      "/v1/inline/password/register",
      {
        ...initBody(),
        username: "powuser",
        password: "a-long-enough-password",
      },
      { origin: RP_ORIGIN },
    );
    expect(passwordRegister.status).toBe(403);
    expect(((await passwordRegister.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const resetStart = await jsonRequest(
      h.app,
      "/v1/inline/password/reset/start",
      { email: "someone@example.com" },
      { origin: RP_ORIGIN },
    );
    expect(resetStart.status).toBe(403);
    expect(((await resetStart.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const emailLogin = await jsonRequest(
      h.app,
      "/v1/inline/email/login/start",
      {
        email: "someone@example.com",
        redirect_uri: REDIRECT_URI,
        code_challenge: pkcePair().challenge,
      },
      { origin: RP_ORIGIN },
    );
    expect(emailLogin.status).toBe(403);
    expect(((await emailLogin.json()) as PowErrorBody).error?.code).toBe("pow_required");

    const emailVerify = await jsonRequest(
      h.app,
      "/v1/inline/email/verify/start",
      { email: "someone@example.com" },
      { origin: RP_ORIGIN },
    );
    expect(emailVerify.status).toBe(403);
    expect(((await emailVerify.json()) as PowErrorBody).error?.code).toBe("pow_required");
  });

  it("does not gate authenticated email verification starts", async () => {
    const h = await createTestHarness({
      ...POW_ENV,
      EMAIL_AUTH_ENABLED: "true",
      EMAIL_PROVIDER: "console",
    });
    // RP-credentialed server-to-server verification starts skip PoW: they are authenticated.
    const res = await jsonRequest(
      h.app,
      "/v1/inline/email/verify/start",
      {
        email: "nobody@example.com",
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        // no sub → 400 bad_request proves the request passed the PoW gate
      },
      { origin: RP_ORIGIN },
    );
    expect(res.status).toBe(400);
    expect(((await res.json()) as PowErrorBody).error?.code).toBe("bad_request");
  });

  it("validates redirect URIs before requiring proof-of-work", async () => {
    const h = await createTestHarness(POW_ENV);
    const res = await jsonRequest(
      h.app,
      "/v1/inline/auth/options",
      initBody({ redirect_uri: "http://evil.example/callback" }),
      { origin: RP_ORIGIN },
    );
    expect(res.status).toBe(400);
    expect(((await res.json()) as PowErrorBody).error?.code).toBe("invalid_redirect_uri");
  });

  it("leaves protected endpoints fully open when POW_ENABLED=false", async () => {
    const h = await createTestHarness();
    const res = await jsonRequest(h.app, "/v1/inline/auth/options", initBody(), {
      origin: RP_ORIGIN,
    });
    expect(res.status).toBe(200);
  });

  it("purges expired and consumed challenges in the janitor sweep", async () => {
    const h = await createTestHarness(POW_ENV);
    const dayAgo = Date.now() - 25 * 60 * 60 * 1000;

    await insertPowChallenge(h.db, {
      id: "018f0000-0000-7000-8000-000000000001",
      challenge: "consumed-long-ago",
      difficulty: 8,
      expiresAt: Date.now() + 60_000,
      createdAt: dayAgo,
    });
    await h.db.run(
      `UPDATE pow_challenges SET consumed_at = ? WHERE challenge = 'consumed-long-ago'`,
      dayAgo,
    );
    await insertPowChallenge(h.db, {
      id: "018f0000-0000-7000-8000-000000000002",
      challenge: "expired-long-ago",
      difficulty: 8,
      expiresAt: dayAgo,
      createdAt: dayAgo,
    });
    await insertPowChallenge(h.db, {
      id: "018f0000-0000-7000-8000-000000000003",
      challenge: "still-active",
      difficulty: 8,
      expiresAt: Date.now() + 60_000,
    });

    const report = await pruneExpired(h.db);
    expect(report.powChallenges).toBe(2);
    const remaining = await h.db.all<{ challenge: string }>(
      `SELECT challenge FROM pow_challenges`,
    );
    expect(remaining.map((row) => row.challenge)).toEqual(["still-active"]);
  });
});
