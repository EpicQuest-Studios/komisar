import { createHmac, timingSafeEqual } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { derivePairwiseSub, signAssertion, userIdBytes, uuidv7 } from "@komisar/crypto";
import { insertUser } from "@komisar/db";
import { loadSigningKey } from "../src/lib/jwks.js";
import { emitSecurityEvent, signWebhookPayload } from "../src/lib/webhooks.js";
import { createTestHarness, operatorAuth, type TestHarness } from "./helpers.js";

const SECRET = "test-webhook-secret-at-least-24c";
const HOOK_URL = "https://ops.example.com/hooks/komisar";

const deps = (env: { EVENT_WEBHOOK_URL?: string; EVENT_WEBHOOK_SECRET?: string }) => ({ env });

function verifySignature(header: string, secret: string, rawBody: string): void {
  const match = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header);
  expect(match, `malformed signature header: ${header}`).not.toBeNull();
  const [, t, v1] = match!;
  const expected = createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex");
  expect(timingSafeEqual(Buffer.from(v1!, "hex"), Buffer.from(expected, "hex"))).toBe(true);
}

function fetchArgs(fetchSpy: { mock: { calls: unknown[][] } }) {
  expect(fetchSpy).toHaveBeenCalledOnce();
  const [input, init] = fetchSpy.mock.calls[0] as [unknown, RequestInit];
  return { url: String(input), init };
}

describe("signWebhookPayload", () => {
  it("produces t=<unix_seconds>,v1=<hmac-sha256-hex> over '<t>.<rawBody>'", () => {
    const rawBody = '{"hello":"world"}';
    const header = signWebhookPayload(SECRET, 1_700_000_000, rawBody);
    expect(header.startsWith("t=1700000000,v1=")).toBe(true);
    verifySignature(header, SECRET, rawBody);
    // A different secret must not verify.
    const v1 = header.split("v1=")[1]!;
    const wrong = createHmac("sha256", "other-secret-other-secret")
      .update(`1700000000.${rawBody}`)
      .digest("hex");
    expect(v1).not.toBe(wrong);
  });
});

describe("emitSecurityEvent", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("no-ops unless both EVENT_WEBHOOK_URL and EVENT_WEBHOOK_SECRET are set", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    await emitSecurityEvent(deps({}), { type: "user.erased", sub: "sub-1", actor: "operator" });
    await emitSecurityEvent(deps({ EVENT_WEBHOOK_URL: HOOK_URL }), {
      type: "user.erased",
      sub: "sub-1",
      actor: "operator",
    });
    await emitSecurityEvent(deps({ EVENT_WEBHOOK_SECRET: SECRET }), {
      type: "user.erased",
      sub: "sub-1",
      actor: "operator",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("POSTs a signed JSON event to the configured webhook", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));

    await emitSecurityEvent(deps({ EVENT_WEBHOOK_URL: HOOK_URL, EVENT_WEBHOOK_SECRET: SECRET }), {
      type: "credential.revoked",
      sub: "pairwise-sub-123",
      actor: "operator",
      data: { credentialId: "cred-9" },
    });

    const { url, init } = fetchArgs(fetchSpy);
    expect(url).toBe(HOOK_URL);
    expect(init.method).toBe("POST");
    expect(init.redirect).toBe("error");
    expect(init.signal).toBeInstanceOf(AbortSignal);

    const headers = new Headers(init.headers);
    expect(headers.get("content-type")).toBe("application/json");
    const signature = headers.get("x-komisar-signature");
    expect(signature).toBeTruthy();

    const rawBody = String(init.body);
    verifySignature(signature!, SECRET, rawBody);

    const payload = JSON.parse(rawBody);
    expect(payload.type).toBe("credential.revoked");
    expect(payload.sub).toBe("pairwise-sub-123");
    expect(payload.actor).toBe("operator");
    expect(payload.data).toEqual({ credentialId: "cred-9" });
    expect(payload.id).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(Number.isNaN(Date.parse(payload.occurredAt))).toBe(false);
  });

  it("omits data when the caller provides none", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));
    await emitSecurityEvent(deps({ EVENT_WEBHOOK_URL: HOOK_URL, EVENT_WEBHOOK_SECRET: SECRET }), {
      type: "password.reset",
      sub: "sub-2",
      actor: "user:sub-2",
    });
    const { init } = fetchArgs(fetchSpy);
    const payload = JSON.parse(String(init.body));
    expect("data" in payload).toBe(false);
  });

  it("logs and swallows non-2xx delivery failures without leaking the secret", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("boom", { status: 500 }));
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    await expect(
      emitSecurityEvent(deps({ EVENT_WEBHOOK_URL: HOOK_URL, EVENT_WEBHOOK_SECRET: SECRET }), {
        type: "user.erased",
        sub: "sub-3",
        actor: "operator",
      }),
    ).resolves.toBeUndefined();

    expect(errorSpy).toHaveBeenCalledOnce();
    const logged = String(errorSpy.mock.calls[0]![0]);
    const entry = JSON.parse(logged);
    expect(entry.level).toBe("error");
    expect(entry.eventType).toBe("user.erased");
    expect(logged).not.toContain(SECRET);
  });

  it("logs and swallows network errors without leaking the secret", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("socket hangup"));
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    await expect(
      emitSecurityEvent(deps({ EVENT_WEBHOOK_URL: HOOK_URL, EVENT_WEBHOOK_SECRET: SECRET }), {
        type: "account.recovered",
        sub: "sub-4",
        actor: "user:sub-4",
      }),
    ).resolves.toBeUndefined();

    expect(errorSpy).toHaveBeenCalledOnce();
    const logged = String(errorSpy.mock.calls[0]![0]);
    expect(logged).toContain("socket hangup");
    expect(logged).not.toContain(SECRET);
  });
});

async function seedUser(h: TestHarness): Promise<{ userId: string; sub: string }> {
  const userId = uuidv7();
  const sub = derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(userId));
  await insertUser(h.db, { id: userId, pairwiseSub: sub });
  return { userId, sub };
}

async function freshIdToken(h: TestHarness, sub: string): Promise<string> {
  const key = await loadSigningKey(
    h.db,
    h.env.JWKS_ENCRYPTION_KEY,
    h.env.JWKS_ENCRYPTION_KEY_PREVIOUS,
  );
  expect(key).toBeTruthy();
  return signAssertion(key!, {
    iss: h.env.API_ORIGIN,
    aud: h.env.CLIENT_ID,
    sub,
    jti: uuidv7(),
    acr: "urn:komisar:acr:passkey",
    authRequestId: uuidv7(),
    authTime: Math.floor(Date.now() / 1000),
  });
}

describe("route-level security event emission", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("DELETE /v1/users/:sub POSTs a signed user.erased event with the operator actor", async () => {
    const h = await createTestHarness({
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: SECRET,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));
    const { sub } = await seedUser(h);

    const res = await h.app.request(`http://test.local/v1/users/${sub}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(res.status).toBe(200);

    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledOnce());
    const { url, init } = fetchArgs(fetchSpy);
    expect(url).toBe(HOOK_URL);
    expect(init.method).toBe("POST");

    const signature = new Headers(init.headers).get("x-komisar-signature");
    expect(signature).toBeTruthy();
    const rawBody = String(init.body);
    verifySignature(signature!, SECRET, rawBody);

    const payload = JSON.parse(rawBody);
    expect(payload.type).toBe("user.erased");
    expect(payload.sub).toBe(sub);
    expect(payload.actor).toBe("operator");
    await h.db.close();
  });

  it("DELETE /v1/inline/account POSTs a signed user.erased event with the user actor", async () => {
    const h = await createTestHarness({
      EVENT_WEBHOOK_URL: HOOK_URL,
      EVENT_WEBHOOK_SECRET: SECRET,
    });
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("{}", { status: 200 }));
    const { sub } = await seedUser(h);
    const idToken = await freshIdToken(h, sub);

    const res = await h.app.request("http://test.local/v1/inline/account", {
      method: "DELETE",
      headers: { authorization: `Bearer ${idToken}` },
    });
    expect(res.status).toBe(200);

    await vi.waitFor(() => expect(fetchSpy).toHaveBeenCalledOnce());
    const { url, init } = fetchArgs(fetchSpy);
    expect(url).toBe(HOOK_URL);
    expect(init.method).toBe("POST");

    const signature = new Headers(init.headers).get("x-komisar-signature");
    expect(signature).toBeTruthy();
    const rawBody = String(init.body);
    verifySignature(signature!, SECRET, rawBody);

    const payload = JSON.parse(rawBody);
    expect(payload.type).toBe("user.erased");
    expect(payload.sub).toBe(sub);
    expect(payload.actor).toBe(`user:${sub}`);
    await h.db.close();
  });

  it("emits nothing on the same routes when the webhook env is unset", async () => {
    const h = await createTestHarness();
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const { sub } = await seedUser(h);

    const res = await h.app.request(`http://test.local/v1/users/${sub}`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(res.status).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(fetchSpy).not.toHaveBeenCalled();
    await h.db.close();
  });
});
