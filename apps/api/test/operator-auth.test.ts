import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { insertUser } from "@komisar/db";
import { pairwiseSubForUser } from "../src/lib/user-resolution.js";
import { createTestHarness, jsonRequest, operatorAuth, type TestHarness } from "./helpers.js";

const rpBasic = (h: TestHarness) =>
  `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`;

function operatorRouteRequests(h: TestHarness, sub: string) {
  return [
    ["GET", "/v1/users"],
    ["GET", "/v1/audit"],
    ["GET", "/v1/stats"],
    ["GET", "/v1/invites"],
    ["POST", "/v1/invites"],
    ["DELETE", `/v1/invites/${randomUUID()}`],
    ["GET", "/v1/roles"],
    ["POST", "/v1/roles"],
    ["DELETE", "/v1/roles/admin"],
    ["GET", "/v1/groups"],
    ["POST", "/v1/groups"],
    ["DELETE", "/v1/groups/engineering"],
    ["GET", "/v1/groups/engineering/roles"],
    ["PUT", "/v1/groups/engineering/roles/admin"],
    ["DELETE", "/v1/groups/engineering/roles/admin"],
    ["GET", "/v1/users/resolve?identifier=subject"],
    ["GET", `/v1/users/${sub}/roles`],
    ["PUT", `/v1/users/${sub}/roles/admin`],
    ["DELETE", `/v1/users/${sub}/roles/admin`],
    ["GET", `/v1/users/${sub}/groups`],
    ["PUT", `/v1/users/${sub}/groups/engineering`],
    ["DELETE", `/v1/users/${sub}/groups/engineering`],
    ["GET", `/v1/users/${sub}/credentials`],
    ["DELETE", `/v1/users/${sub}/credentials/credential-x`],
    ["DELETE", `/v1/users/${sub}`],
  ] as const;
}

describe("operator bearer token authentication", () => {
  it("accepts Authorization: Bearer <OPERATOR_TOKEN> on the operator surface", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });
    const sub = pairwiseSubForUser(h, userId);

    for (const [method, path] of operatorRouteRequests(h, sub)) {
      const res = await h.app.request(`http://test.local${path}`, {
        method,
        headers: {
          authorization: operatorAuth(h),
          ...(method === "POST" ? { "content-type": "application/json" } : {}),
        },
        ...(method === "POST" ? { body: "{}" } : {}),
      });
      // Any non-401 status proves the bearer token authorized the request;
      // 400/404 still apply for malformed names and missing resources.
      expect(res.status, `${method} ${path}`).not.toBe(401);
    }
  });

  it("rejects RP CLIENT_ID/CLIENT_SECRET on every operator route", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });
    const sub = pairwiseSubForUser(h, userId);

    for (const [method, path] of operatorRouteRequests(h, sub)) {
      const basic = await h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: rpBasic(h) },
      });
      expect(basic.status, `${method} ${path} via HTTP Basic`).toBe(401);
      if (method !== "GET") {
        const bodyCreds = await jsonRequest(
          h.app,
          path,
          { client_id: h.env.CLIENT_ID, client_secret: h.env.CLIENT_SECRET },
          { method },
        );
        expect(bodyCreds.status, `${method} ${path} via body credentials`).toBe(401);
      }
    }
  });

  it("rejects missing, malformed, and wrong bearer tokens without echoing them", async () => {
    const h = await createTestHarness();
    for (const authorization of [
      undefined,
      "Bearer",
      "Bearer wrong-operator-token",
      `Bearer ${h.env.OPERATOR_TOKEN}extra`,
      `Basic ${Buffer.from("default:wrong").toString("base64")}`,
    ]) {
      const res = await h.app.request("http://test.local/v1/users", {
        headers: authorization === undefined ? {} : { authorization },
      });
      expect(res.status).toBe(401);
      expect(JSON.stringify(await res.json())).not.toContain("wrong-operator-token");
    }
  });

  it("does not accept OPERATOR_TOKEN as client credentials on POST /v1/token", async () => {
    const h = await createTestHarness();
    const bearer = await jsonRequest(h.app, "/v1/token", {
      grant_type: "authorization_code",
      code: "some-authorization-code",
      client_id: h.env.CLIENT_ID,
      client_secret: h.env.OPERATOR_TOKEN,
      redirect_uri: "http://localhost:4000/callback",
      code_verifier: "x".repeat(64),
    });
    expect(bearer.status).toBe(401);
    expect(((await bearer.json()) as { error: { code: string } }).error.code).toBe("invalid_client");

    const viaHeader = await h.app.request("http://test.local/v1/token", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: operatorAuth(h),
      },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code: "some-authorization-code",
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        redirect_uri: "http://localhost:4000/callback",
        code_verifier: "x".repeat(64),
      }),
    });
    // A Bearer Authorization header is not an RP credential channel; valid body
    // credentials still drive the exchange to the 400 invalid_grant outcome.
    expect(viaHeader.status).toBe(400);
  });

  it("records operator as the audit actor on operator-initiated mutations", async () => {
    const h = await createTestHarness();
    const created = await jsonRequest(
      h.app,
      "/v1/roles",
      { name: "audited-role" },
      { headers: { authorization: operatorAuth(h) } },
    );
    expect(created.status).toBe(201);

    const auditRes = await h.app.request(
      "http://test.local/v1/audit?action=role.created",
      { headers: { authorization: operatorAuth(h) } },
    );
    expect(auditRes.status).toBe(200);
    const body = await auditRes.json() as { events: { actor: string; action: string }[] };
    expect(body.events).toEqual([
      expect.objectContaining({ action: "role.created", actor: "operator" }),
    ]);
  });

  it("serves GET /v1/users/:sub with operator auth and rejects RP credentials", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId, username: "alice" });
    const sub = pairwiseSubForUser(h, userId);

    const unauth = await h.app.request(`http://test.local/v1/users/${sub}`, {
      headers: { authorization: rpBasic(h) },
    });
    expect(unauth.status).toBe(401);

    const ok = await h.app.request(`http://test.local/v1/users/${sub}`, {
      headers: { authorization: operatorAuth(h) },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({
      sub,
      username: "alice",
      status: "active",
      hasPassword: false,
      passkeyCount: 0,
    });

    const missing = await h.app.request("http://test.local/v1/users/nonexistent", {
      headers: { authorization: operatorAuth(h) },
    });
    expect(missing.status).toBe(404);
  });
});
