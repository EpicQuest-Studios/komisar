import { randomBytes, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AuditListResponseSchema,
  GroupListResponseSchema,
  InviteListResponseSchema,
  RoleListResponseSchema,
  StatsResponseSchema,
  UserListResponseSchema,
} from "@komisar/contracts";
import { derivePairwiseSub, userIdBytes, uuidv7 } from "@komisar/crypto";
import {
  consumeRegistrationInvite,
  insertAuditEvent,
  insertCredential,
  insertGroup,
  insertRegistrationInvite,
  insertRole,
  insertUser,
  upsertPasswordCredential,
} from "@komisar/db";
import { createTestHarness, operatorAuth, type TestHarness } from "./helpers.js";

function operatorRequest(
  h: TestHarness,
  path: string,
  init: { method?: string; authorization?: string } = {},
) {
  return h.app.request(`http://test.local${path}`, {
    method: init.method ?? "GET",
    headers: { authorization: init.authorization ?? operatorAuth(h) },
  });
}

function withQuery(path: string, params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined) search.set(name, String(value));
  }
  const query = search.toString();
  return query ? `${path}?${query}` : path;
}

describe("operator-authenticated management list, audit, and stats API", () => {
  it("requires the operator bearer token for users, audit, and stats without echoing it", async () => {
    const h = await createTestHarness();
    const wrongToken = "wrong-management-token";
    const rpBasic = `Basic ${Buffer.from(`${h.env.CLIENT_ID}:${h.env.CLIENT_SECRET}`).toString("base64")}`;
    for (const path of ["/v1/users", "/v1/audit", "/v1/stats"]) {
      expect((await h.app.request(`http://test.local${path}`)).status).toBe(401);
      const res = await operatorRequest(h, path, { authorization: `Bearer ${wrongToken}` });
      expect(res.status).toBe(401);
      expect(JSON.stringify(await res.json())).not.toContain(wrongToken);
      // The RP client credential pair no longer authorizes operator endpoints.
      expect((await operatorRequest(h, path, { authorization: rpBasic })).status).toBe(401);
    }
  });

  it("rejects invalid limits, sorts, orders, filters, and cursors with 400", async () => {
    const h = await createTestHarness();
    const badRequests = [
      "/v1/users?limit=0",
      "/v1/users?limit=501",
      "/v1/users?limit=abc",
      "/v1/users?sort=id",
      "/v1/users?order=sideways",
      "/v1/users?cursor=not-a-cursor!!!",
      "/v1/roles?sort=description",
      "/v1/groups?sort=id",
      "/v1/invites?sort=name",
      "/v1/invites?status=revoked",
      "/v1/audit?order=sideways",
      "/v1/audit?from=2000&to=1000",
      "/v1/audit?cursor=also-not-a-cursor!!!",
    ];
    for (const path of badRequests) {
      const res = await operatorRequest(h, path);
      expect(res.status, path).toBe(400);
      const body = await res.json() as { error?: { code?: string } };
      expect(body.error?.code).toBe("bad_request");
    }
  });

  it("paginates users without gaps or duplicates and returns safe pairwise descriptors", async () => {
    const h = await createTestHarness();
    const base = 1_700_001_000_000;
    const specs = [
      { username: "alpha", email: "alpha@example.com", status: "active", createdAt: base },
      { username: "bravo", email: "bravo@example.com", status: "active", createdAt: base + 1_000 },
      { username: "charlie", email: null, status: "disabled", createdAt: base + 1_000 },
      { username: null, email: "nullmail@example.com", status: "active", createdAt: base + 2_000 },
      { username: "delta", email: "delta@example.net", status: "active", createdAt: base + 3_000 },
    ];
    const ids: string[] = [];
    for (const spec of specs) {
      const id = randomUUID();
      ids.push(id);
      await insertUser(h.db, { id, ...spec });
    }
    await insertCredential(h.db, {
      id: randomUUID(),
      userId: ids[0]!,
      credentialId: "credential-a",
      publicKey: new Uint8Array([4, 1, 2]),
      counter: 0,
    });
    await insertCredential(h.db, {
      id: randomUUID(),
      userId: ids[0]!,
      credentialId: "credential-b",
      publicKey: new Uint8Array([4, 1, 3]),
      counter: 0,
    });
    await upsertPasswordCredential(h.db, {
      id: randomUUID(),
      userId: ids[0]!,
      passwordHash: "argon2id$api-test-not-a-real-secret",
    });

    const pages = [];
    let cursor: string | undefined;
    do {
      const res = await operatorRequest(h, withQuery("/v1/users", {
        limit: 2,
        cursor,
        sort: "created_at",
        order: "asc",
      }));
      expect(res.status).toBe(200);
      const page = UserListResponseSchema.parse(await res.json());
      pages.push(page);
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);

    const users = pages.flatMap((page) => page.users);
    expect(users).toHaveLength(specs.length);
    expect(new Set(users.map((user) => user.sub)).size).toBe(specs.length);
    expect(pages.at(-1)?.nextCursor).toBeNull();
    const alpha = users.find((user) => user.username === "alpha");
    expect(alpha).toMatchObject({
      sub: derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(ids[0]!)),
      email: "alpha@example.com",
      emailVerified: false,
      status: "active",
      hasPassword: true,
      passkeyCount: 2,
    });
    for (const user of users) {
      expect(user).not.toHaveProperty("id");
      expect(user).not.toHaveProperty("pairwise_sub");
      expect(user).not.toHaveProperty("passwordHash");
      expect(user).not.toHaveProperty("password_hash");
    }
    expect(JSON.stringify(users)).not.toContain("api-test-not-a-real-secret");

    const filtered = await operatorRequest(h, withQuery("/v1/users", {
      q: "EXAMPLE.COM",
      status: "active",
      sort: "email",
      order: "asc",
    }));
    expect(filtered.status).toBe(200);
    const filteredBody = UserListResponseSchema.parse(await filtered.json());
    expect(filteredBody.users.map((user) => user.username)).toEqual(["alpha", "bravo", null]);

    const disabled = await operatorRequest(h, "/v1/users?status=disabled");
    expect(UserListResponseSchema.parse(await disabled.json()).users.map((user) => user.username)).toEqual(["charlie"]);
  });

  it("supports cursor validation errors when a cursor is reused with a different sort or order", async () => {
    const h = await createTestHarness();
    for (const username of ["alpha", "bravo", "charlie"]) {
      await insertUser(h.db, { id: randomUUID(), username });
    }
    const first = UserListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/users?limit=1&sort=username&order=asc")).json(),
    );
    expect(first.nextCursor).toBeTruthy();
    for (const path of [
      withQuery("/v1/users", { cursor: first.nextCursor ?? undefined, sort: "created_at" }),
      withQuery("/v1/users", { cursor: first.nextCursor ?? undefined, sort: "username", order: "desc" }),
    ]) {
      const res = await operatorRequest(h, path);
      expect(res.status).toBe(400);
    }
  });

  it("paginates and filters roles and groups while preserving existing response keys", async () => {
    const h = await createTestHarness();
    const base = 1_700_001_100_000;
    for (const [index, name] of ["admin", "billing:read", "editor", "viewer"].entries()) {
      await insertRole(h.db, {
        id: uuidv7(),
        name,
        description: name === "billing:read" ? "Billing Operations" : null,
        createdAt: base + index * 1000,
      });
    }
    for (const name of ["engineering", "finance", "ops"]) {
      await insertGroup(h.db, {
        id: uuidv7(),
        name,
        description: name === "ops" ? "Operations" : null,
        createdAt: base,
      });
    }

    const rolePages = [];
    let roleCursor: string | undefined;
    do {
      const res = await operatorRequest(h, withQuery("/v1/roles", { limit: 2, cursor: roleCursor }));
      expect(res.status).toBe(200);
      const page = RoleListResponseSchema.parse(await res.json());
      rolePages.push(page);
      roleCursor = page.nextCursor ?? undefined;
    } while (roleCursor !== undefined);
    expect(rolePages.flatMap((page) => page.roles).map((role) => role.name)).toEqual([
      "admin",
      "billing:read",
      "editor",
      "viewer",
    ]);

    const filteredRoles = RoleListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/roles?q=billing%20operations")).json(),
    );
    expect(filteredRoles.roles.map((role) => role.name)).toEqual(["billing:read"]);
    expect(filteredRoles).toHaveProperty("nextCursor", null);

    const groups = GroupListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/groups?limit=2&sort=created_at&order=desc")).json(),
    );
    expect(groups.groups).toHaveLength(2);
    expect(groups.nextCursor).toBeTruthy();
    const groupsPageTwo = GroupListResponseSchema.parse(
      await (await operatorRequest(h, withQuery("/v1/groups", {
        limit: 2,
        sort: "created_at",
        order: "desc",
        cursor: groups.nextCursor ?? undefined,
      }))).json(),
    );
    expect(groupsPageTwo.groups).toHaveLength(1);
    expect(groupsPageTwo.nextCursor).toBeNull();
    expect(new Set([...groups.groups, ...groupsPageTwo.groups].map((group) => group.name)).size).toBe(3);
  });

  it("paginates, sorts, and filters invite metadata without exposing token material", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });
    const at = Date.now();
    const inviteSpecs = [
      { label: "active", createdAt: at - 1000, expiresAt: at + 60_000 },
      { label: "expired", createdAt: at - 2000, expiresAt: at - 1000 },
      { label: "consumed", createdAt: at - 3000, expiresAt: at + 90_000 },
    ];
    const ids: string[] = [];
    for (const spec of inviteSpecs) {
      const id = randomUUID();
      ids.push(id);
      await insertRegistrationInvite(h.db, {
        id,
        tokenHash: randomBytes(32),
        ...spec,
      });
    }
    expect(await consumeRegistrationInvite(h.db, ids[2]!, userId, at - 500)).toBe(true);

    const first = InviteListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/invites?limit=2")).json(),
    );
    expect(first.invites.map((invite) => invite.label)).toEqual(["active", "expired"]);
    expect(first.nextCursor).toBeTruthy();
    const second = InviteListResponseSchema.parse(
      await (await operatorRequest(h, withQuery("/v1/invites", {
        limit: 2,
        cursor: first.nextCursor ?? undefined,
      }))).json(),
    );
    expect(second.invites.map((invite) => invite.label)).toEqual(["consumed"]);
    expect(second.nextCursor).toBeNull();
    expect(JSON.stringify({ first, second })).not.toContain("token_hash");
    expect(JSON.stringify({ first, second })).not.toContain("tokenHash");

    for (const [status, labels] of [
      ["active", ["active"]],
      ["expired", ["expired"]],
      ["consumed", ["consumed"]],
    ] as const) {
      const res = await operatorRequest(h, `/v1/invites?status=${status}`);
      expect(res.status).toBe(200);
      const body = InviteListResponseSchema.parse(await res.json());
      expect(body.invites.map((invite) => [invite.label, invite.status])).toEqual(
        labels.map((label) => [label, status]),
      );
    }

    const byExpiry = InviteListResponseSchema.parse(
      await (await operatorRequest(h, "/v1/invites?sort=expires_at&order=asc")).json(),
    );
    expect(byExpiry.invites.map((invite) => invite.label)).toEqual(["expired", "active", "consumed"]);
  });

  it("paginates and filters audit events newest-first by default", async () => {
    const h = await createTestHarness();
    const base = 1_700_001_200_000;
    const events = [
      { actor: "system", action: "user.created", target: "user:a", createdAt: base },
      { actor: "rp:default", action: "role.created", target: "role:admin", createdAt: base + 1000 },
      { actor: "rp:default", action: "role.created", target: "role:editor", createdAt: base + 1000 },
      { actor: "system", action: "invite.consumed", target: null, createdAt: base + 2000 },
    ];
    for (const event of events) {
      await insertAuditEvent(h.db, { id: uuidv7(), ...event });
    }

    const pages = [];
    let cursor: string | undefined;
    do {
      const res = await operatorRequest(h, withQuery("/v1/audit", { limit: 2, cursor }));
      expect(res.status).toBe(200);
      const page = AuditListResponseSchema.parse(await res.json());
      pages.push(page);
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined);
    const auditEvents = pages.flatMap((page) => page.events);
    expect(auditEvents).toHaveLength(events.length);
    expect(new Set(auditEvents.map((event) => event.id)).size).toBe(events.length);
    for (let i = 1; i < auditEvents.length; i += 1) {
      expect(auditEvents[i - 1]!.createdAt).toBeGreaterThanOrEqual(auditEvents[i]!.createdAt);
    }

    const filtered = await operatorRequest(h, withQuery("/v1/audit", {
      action: "role.created",
      actor: "rp:default",
      from: base,
      to: base + 1000,
      order: "asc",
    }));
    expect(filtered.status).toBe(200);
    const filteredBody = AuditListResponseSchema.parse(await filtered.json());
    expect(filteredBody.events).toHaveLength(2);
    expect(filteredBody.events.every((event) => event.action === "role.created")).toBe(true);

    const target = await operatorRequest(h, `/v1/audit?target=${encodeURIComponent("role:admin")}`);
    expect(AuditListResponseSchema.parse(await target.json()).events).toHaveLength(1);
  });

  it("returns authenticated table-count stats", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });
    await insertCredential(h.db, {
      id: randomUUID(),
      userId,
      credentialId: "stats-credential",
      publicKey: new Uint8Array([4, 1, 2]),
      counter: 0,
    });
    await insertAuditEvent(h.db, {
      id: uuidv7(),
      actor: "system",
      action: "stats.test",
    });

    const res = await operatorRequest(h, "/v1/stats");
    expect(res.status).toBe(200);
    const stats = StatsResponseSchema.parse(await res.json());
    expect(stats.counts).toMatchObject({
      users: 1,
      credentials: 1,
      active_jwks_keys: 1,
      audit_events: 1,
    });
    expect(stats.counts.auth_requests_24h).toBe(0);
  });
});
