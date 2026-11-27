import { randomUUID } from "node:crypto";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet, type JWTPayload } from "jose";
import { describe, expect, it } from "vitest";
import {
  GroupDescriptorSchema,
  GroupListResponseSchema,
  GroupRolesResponseSchema,
  RoleDescriptorSchema,
  RoleListResponseSchema,
  UserGroupsResponseSchema,
  UserResolveResponseSchema,
  UserRolesResponseSchema,
} from "@komisar/contracts";
import {
  getGroupByName,
  getRoleByName,
  getUserByUsername,
  insertGroup,
  insertRole,
  insertUser,
  assignGroupToUser,
  assignRoleToGroup,
  assignRoleToUser,
} from "@komisar/db";
import { uuidv7 } from "@komisar/crypto";
import { createTestHarness, jsonRequest, operatorAuth, pkcePair, type TestHarness } from "./helpers.js";
import { pairwiseSubForUser } from "../src/lib/user-resolution.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";

function operatorRequest(
  h: TestHarness,
  path: string,
  init: { method?: string; body?: unknown; authorization?: string } = {},
) {
  return h.app.request(`http://test.local${path}`, {
    method: init.method ?? (init.body === undefined ? "GET" : "POST"),
    headers: {
      authorization: init.authorization ?? operatorAuth(h),
      ...(init.body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
}

async function createRole(h: TestHarness, name: string, description?: string) {
  const res = await operatorRequest(h, "/v1/roles", {
    body: { name, ...(description ? { description } : {}) },
  });
  expect(res.status).toBe(201);
  return RoleDescriptorSchema.parse(await res.json());
}

async function createGroup(h: TestHarness, name: string, description?: string) {
  const res = await operatorRequest(h, "/v1/groups", {
    body: { name, ...(description ? { description } : {}) },
  });
  expect(res.status).toBe(201);
  return GroupDescriptorSchema.parse(await res.json());
}

async function registerPasswordUser(h: TestHarness, username: string) {
  const { verifier, challenge } = pkcePair();
  const res = await jsonRequest(h.app, "/v1/inline/password/register", {
    username,
    password: PASSWORD,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
  }, { origin: RP_ORIGIN });
  expect(res.status).toBe(201);
  const body = await res.json() as { code: string };
  const user = await getUserByUsername(h.db, username);
  expect(user).toBeTruthy();
  return { code: body.code, verifier, user: user! };
}

async function exchangeAndVerify(
  h: TestHarness,
  input: { code: string; verifier: string },
): Promise<JWTPayload> {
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
  return payload;
}

async function countRows(h: TestHarness, table: string): Promise<number> {
  return (await h.db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count FROM ${table}`,
  ))?.count ?? 0;
}

describe("RBAC management API", () => {
  it("requires the operator bearer token on every role, group, assignment, and resolver route", async () => {
    const h = await createTestHarness();
    const wrong = "Bearer wrong-token-value";
    const rpBasic = `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`;
    const requests: [string, string][] = [
      ["GET", "/v1/roles"],
      ["POST", "/v1/roles"],
      ["DELETE", "/v1/roles/admin"],
      ["GET", "/v1/groups"],
      ["POST", "/v1/groups"],
      ["DELETE", "/v1/groups/engineering"],
      ["GET", "/v1/groups/engineering/roles"],
      ["PUT", "/v1/groups/engineering/roles/admin"],
      ["DELETE", "/v1/groups/engineering/roles/admin"],
      ["GET", "/v1/users/subject/roles"],
      ["PUT", "/v1/users/subject/roles/admin"],
      ["DELETE", "/v1/users/subject/roles/admin"],
      ["GET", "/v1/users/subject/groups"],
      ["PUT", "/v1/users/subject/groups/engineering"],
      ["DELETE", "/v1/users/subject/groups/engineering"],
      ["GET", "/v1/users/resolve?identifier=subject"],
    ];
    for (const [method, path] of requests) {
      const unauthenticated = await h.app.request(`http://test.local${path}`, { method });
      expect(unauthenticated.status, `${method} ${path} unauthenticated`).toBe(401);
      const wrongToken = await h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: wrong },
      });
      expect(wrongToken.status, `${method} ${path} wrong token`).toBe(401);
      const body = await wrongToken.json() as { error?: { code?: string }; error_description?: string };
      expect(JSON.stringify(body)).not.toContain("wrong-token-value");
      const rpAttempt = await h.app.request(`http://test.local${path}`, {
        method,
        headers: { authorization: rpBasic },
      });
      expect(rpAttempt.status, `${method} ${path} RP client credentials`).toBe(401);
    }
  });

  it("creates, validates, lists, and deletes canonical role and group definitions", async () => {
    const h = await createTestHarness();
    const roleBody = {
      name: "billing:read",
      description: "Read billing state",
    };
    const createdRole = await jsonRequest(h.app, "/v1/roles", roleBody, {
      headers: { authorization: operatorAuth(h) },
    });
    expect(createdRole.status).toBe(201);
    expect(RoleDescriptorSchema.parse(await createdRole.json())).toMatchObject({
      name: "billing:read",
      description: "Read billing state",
    });
    expect(
      (
        await jsonRequest(h.app, "/v1/roles", roleBody, {
          headers: { authorization: operatorAuth(h) },
        })
      ).status,
    ).toBe(409);

    const createdGroup = await operatorRequest(h, "/v1/groups", {
      body: { name: "finance.team_1", description: "Finance" },
    });
    expect(createdGroup.status).toBe(201);
    expect(GroupDescriptorSchema.parse(await createdGroup.json())).toMatchObject({
      name: "finance.team_1",
      description: "Finance",
    });
    expect((await operatorRequest(h, "/v1/groups", { body: { name: "finance.team_1" } })).status).toBe(409);

    for (const invalid of ["Admin", "-admin", "", "a".repeat(65), "bad name"]) {
      expect((await operatorRequest(h, "/v1/roles", { body: { name: invalid } })).status).toBe(400);
      expect((await operatorRequest(h, "/v1/groups", { body: { name: invalid } })).status).toBe(400);
    }

    const roles = RoleListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/roles")).json(),
    );
    expect(roles.roles.map((role) => role.name)).toEqual(["billing:read"]);
    const groups = GroupListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/groups")).json(),
    );
    expect(groups.groups.map((group) => group.name)).toEqual(["finance.team_1"]);

    expect((await operatorRequest(h, "/v1/roles/billing:read", { method: "DELETE" })).status).toBe(200);
    expect((await operatorRequest(h, "/v1/roles/billing:read", { method: "DELETE" })).status).toBe(404);
    expect((await operatorRequest(h, "/v1/groups/finance.team_1", { method: "DELETE" })).status).toBe(200);
    expect((await operatorRequest(h, "/v1/groups/finance.team_1", { method: "DELETE" })).status).toBe(404);

    const auditRows = await h.db.all<{ action: string; target: string | null }>(
      "SELECT action, target FROM audit_events ORDER BY created_at, action",
    );
    expect(auditRows).toEqual(expect.arrayContaining([
      expect.objectContaining({ action: "role.created", target: "role:billing:read" }),
      expect.objectContaining({ action: "role.deleted", target: "role:billing:read" }),
      expect.objectContaining({ action: "group.created", target: "group:finance.team_1" }),
      expect.objectContaining({ action: "group.deleted", target: "group:finance.team_1" }),
    ]));
  });

  it("inherits group roles into effective roles and mints roles/groups id_token claims", async () => {
    const h = await createTestHarness({ PASSWORD_AUTH_ENABLED: true });
    await createRole(h, "admin");
    await createRole(h, "editor");
    await createRole(h, "viewer");
    await createGroup(h, "engineering");
    const registration = await registerPasswordUser(h, "rbac-user");
    const sub = pairwiseSubForUser(h, registration.user.id);

    for (const [method, path, expected] of [
      ["PUT", "/v1/groups/engineering/roles/admin", 200],
      ["PUT", "/v1/groups/engineering/roles/editor", 200],
      ["PUT", `/v1/users/${sub}/roles/viewer`, 200],
      ["PUT", `/v1/users/${sub}/roles/editor`, 200],
      ["PUT", `/v1/users/${sub}/groups/engineering`, 200],
      ["PUT", `/v1/users/${sub}/groups/engineering`, 200],
    ] as const) {
      const res = await operatorRequest(h, path, { method });
      expect(res.status, `${method} ${path}`).toBe(expected);
    }

    const userRoles = UserRolesResponseSchema.parse(
      await (await operatorRequest(h, `/v1/users/${sub}/roles`)).json(),
    );
    expect(userRoles).toEqual({
      sub,
      roles: ["admin", "editor", "viewer"],
      directRoles: ["editor", "viewer"],
    });
    const userGroups = UserGroupsResponseSchema.parse(
      await (await operatorRequest(h, `/v1/users/${sub}/groups`)).json(),
    );
    expect(userGroups).toEqual({ sub, groups: ["engineering"] });
    const groupRoles = GroupRolesResponseSchema.parse(
      await (await operatorRequest(h, "/v1/groups/engineering/roles")).json(),
    );
    expect(groupRoles).toEqual({ group: "engineering", roles: ["admin", "editor"] });

    const claims = await exchangeAndVerify(h, registration);
    expect(claims.sub).toBe(sub);
    expect(claims.roles).toEqual(["admin", "editor", "viewer"]);
    expect(claims.groups).toEqual(["engineering"]);

    const discovery = await (await h.app.request("http://test.local/.well-known/openid-configuration")).json() as { claims_supported?: string[] };
    expect(discovery.claims_supported).toEqual(expect.arrayContaining(["roles", "groups"]));

    expect((await operatorRequest(h, `/v1/users/${sub}/roles/viewer`, { method: "DELETE" })).status).toBe(200);
    const afterRevoke = UserRolesResponseSchema.parse(
      await (await operatorRequest(h, `/v1/users/${sub}/roles`)).json(),
    );
    expect(afterRevoke.roles).toEqual(["admin", "editor"]);
    expect(afterRevoke.directRoles).toEqual(["editor"]);
    expect((await operatorRequest(h, `/v1/users/${sub}/roles/viewer`, { method: "DELETE" })).status).toBe(404);
  });

  it("omits empty roles and groups claims for users without assignments", async () => {
    const h = await createTestHarness({ PASSWORD_AUTH_ENABLED: true });
    const registration = await registerPasswordUser(h, "plain-user");
    const claims = await exchangeAndVerify(h, registration);
    expect(claims.roles).toBeUndefined();
    expect(claims.groups).toBeUndefined();
  });

  it("resolves sub, username, and verified email but rejects unverified-email resolution", async () => {
    const h = await createTestHarness();
    const verifiedAt = Date.now();
    await insertUser(h.db, {
      id: randomUUID(),
      username: "resolve-user",
      email: "verified@example.com",
      emailVerifiedAt: verifiedAt,
    });
    const user = (await getUserByUsername(h.db, "resolve-user"))!;
    const sub = pairwiseSubForUser(h, user.id);

    for (const identifier of [sub, "RESOLVE-USER", "Verified@Example.com"]) {
      const res = await operatorRequest(h, `/v1/users/resolve?identifier=${encodeURIComponent(identifier)}`);
      expect(res.status, identifier).toBe(200);
      expect(UserResolveResponseSchema.parse(await res.json())).toEqual({
        sub,
        username: "resolve-user",
        email: "verified@example.com",
        emailVerified: true,
      });
    }

    await insertUser(h.db, {
      id: randomUUID(),
      username: "unverified-user",
      email: "unverified@example.com",
      emailVerifiedAt: null,
    });
    const unverified = await operatorRequest(
      h,
      `/v1/users/resolve?identifier=${encodeURIComponent("Unverified@Example.com")}`,
    );
    expect(unverified.status).toBe(403);
    const unverifiedBody = await unverified.json() as Record<string, unknown>;
    expect((unverifiedBody.error as { code: string }).code).toBe("email_not_verified");
    expect(JSON.stringify(unverifiedBody)).not.toContain("unverified@example.com");
    expect((await operatorRequest(h, "/v1/users/resolve?identifier=unknown-user")).status).toBe(404);
    expect((await operatorRequest(h, "/v1/users/resolve")).status).toBe(400);
  });

  it("cascades assignment cleanup across role, group, and user deletion", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });
    const sub = pairwiseSubForUser(h, userId);
    await insertRole(h.db, { id: uuidv7(), name: "temp-role" });
    await insertGroup(h.db, { id: uuidv7(), name: "temp-group" });
    const roleRow = (await getRoleByName(h.db, "temp-role"))!;
    const groupRow = (await getGroupByName(h.db, "temp-group"))!;
    await assignRoleToUser(h.db, userId, roleRow.id);
    await assignGroupToUser(h.db, userId, groupRow.id);
    await assignRoleToGroup(h.db, groupRow.id, roleRow.id);
    expect(await countRows(h, "user_roles")).toBe(1);
    expect(await countRows(h, "user_groups")).toBe(1);
    expect(await countRows(h, "group_roles")).toBe(1);

    expect((await operatorRequest(h, "/v1/roles/temp-role", { method: "DELETE" })).status).toBe(200);
    expect(await countRows(h, "user_roles")).toBe(0);
    expect(await countRows(h, "group_roles")).toBe(0);
    expect(await countRows(h, "user_groups")).toBe(1);

    const replacementRoleId = uuidv7();
    await insertRole(h.db, { id: replacementRoleId, name: "replacement-role" });
    await assignRoleToGroup(h.db, groupRow.id, replacementRoleId);
    expect((await operatorRequest(h, "/v1/groups/temp-group", { method: "DELETE" })).status).toBe(200);
    expect(await countRows(h, "user_groups")).toBe(0);
    expect(await countRows(h, "group_roles")).toBe(0);

    await assignRoleToUser(h.db, userId, replacementRoleId);
    expect(await countRows(h, "user_roles")).toBe(1);
    expect((await operatorRequest(h, `/v1/users/${sub}`, { method: "DELETE" })).status).toBe(200);
    expect(await countRows(h, "user_roles")).toBe(0);
  });
});
