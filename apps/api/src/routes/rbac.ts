import { Hono } from "hono";
import { z } from "zod";
import {
  GroupCreateRequestSchema,
  RbacNameSchema,
  RoleCreateRequestSchema,
} from "@komisar/contracts";
import { normalizeEmail, normalizeUsername, uuidv7 } from "@komisar/crypto";
import {
  assignGroupToUser,
  assignRoleToGroup,
  assignRoleToUser,
  deleteGroupByName,
  deleteRoleByName,
  getGroupByName,
  getRoleByName,
  getUserByEmail,
  getUserByUsername,
  insertGroup,
  insertRole,
  listDirectRolesForUser,
  listEffectiveRolesForUser,
  listGroupsForUser,
  listRolesForGroup,
  queryGroups,
  queryRoles,
  revokeGroupFromUser,
  revokeRoleFromGroup,
  revokeRoleFromUser,
  type Db,
  type GroupRow,
  type RoleRow,
  type UserRow,
} from "@komisar/db";
import type { AppDeps } from "../app.js";
import { audit, reqMeta } from "../lib/audit.js";
import { authenticateOperator } from "../lib/operator-auth.js";
import { cursorQueryParam, limitQueryParam, orderQueryParam } from "../lib/list-query.js";
import { abortTx, transact } from "../lib/tx.js";
import { pairwiseSubForUser, resolveUserBySub, resolveUserBySubInDb } from "../lib/user-resolution.js";
import { emitSecurityEvent } from "../lib/webhooks.js";

const err = (code: string, message: string) => ({
  error: { code, message },
  error_description: message,
});

const SubSchema = z.string().min(1).max(256);
const IdentifierSchema = z.string().min(1).max(320);
const RbacListQuerySchema = z.object({
  limit: limitQueryParam,
  cursor: cursorQueryParam,
  sort: z.enum(["name", "created_at"]).optional(),
  order: orderQueryParam,
  q: z.string().min(1).max(256).optional(),
});

function roleDescriptor(row: RoleRow) {
  return {
    name: row.name,
    description: row.description,
    createdAt: row.created_at,
  };
}

function groupDescriptor(row: GroupRow) {
  return {
    name: row.name,
    description: row.description,
    createdAt: row.created_at,
  };
}

function isUniqueViolation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return message.includes("UNIQUE constraint failed") || message.includes("duplicate key value");
}

function operatorAuthorized(
  c: Parameters<typeof authenticateOperator>[0],
  deps: AppDeps,
): boolean {
  return authenticateOperator(c, deps).authorized;
}

function rbacNameParam(c: { req: { param: (name: string) => string } }, param: string): string {
  return RbacNameSchema.parse(c.req.param(param));
}

function subParam(c: { req: { param: (name: string) => string } }): string {
  return SubSchema.parse(c.req.param("sub"));
}

function userMetadata(deps: AppDeps, user: UserRow) {
  return {
    sub: pairwiseSubForUser(deps, user.id),
    username: user.username,
    email: user.email,
    emailVerified: user.email !== null && user.email_verified_at !== null,
  };
}

type IdentifierResolution =
  | { status: "resolved"; user: UserRow }
  | { status: "not_found" }
  | { status: "email_not_verified" };

async function resolveUserIdentifier(deps: AppDeps, rawIdentifier: string): Promise<IdentifierResolution> {
  const identifier = rawIdentifier.trim();
  if (!identifier) return { status: "not_found" };

  if (identifier.includes("@")) {
    const emailUser = await getUserByEmail(deps.db, normalizeEmail(identifier));
    if (!emailUser) return { status: "not_found" };
    if (emailUser.email_verified_at === null) return { status: "email_not_verified" };
    return { status: "resolved", user: emailUser };
  }

  const user =
    await resolveUserBySub(deps, identifier) ??
    await getUserByUsername(deps.db, normalizeUsername(identifier));
  return user ? { status: "resolved", user } : { status: "not_found" };
}

async function resolvePathUser(deps: AppDeps, db: Db, sub: string): Promise<UserRow | undefined> {
  return resolveUserBySubInDb(deps, db, sub);
}

export function rbacRoutes(deps: AppDeps) {
  const app = new Hono();
  const actor = "operator";

  app.post("/v1/roles", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const body = RoleCreateRequestSchema.parse(await c.req.json());
    const createdAt = Date.now();
    const role = {
      id: uuidv7(),
      name: body.name,
      description: body.description ?? null,
      created_at: createdAt,
    };

    try {
      const created = await transact(deps.db, async (tx) => {
        if (await getRoleByName(tx, body.name)) abortTx("conflict");
        await insertRole(tx, {
          id: role.id,
          name: role.name,
          description: role.description,
          createdAt,
        });
        await audit(tx, "role.created", `role:${body.name}`, actor, reqMeta(c, deps.env));
        return role;
      });
      if ("error" in created) {
        return c.json(err("conflict", "role already exists"), 409);
      }
      return c.json(roleDescriptor(created), 201);
    } catch (error) {
      if (isUniqueViolation(error)) {
        return c.json(err("conflict", "role already exists"), 409);
      }
      throw error;
    }
  });

  app.get("/v1/roles", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = RbacListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      q: c.req.query("q"),
    });
    const page = await queryRoles(deps.db, query);
    return c.json({ roles: page.rows.map(roleDescriptor), nextCursor: page.nextCursor });
  });

  app.delete("/v1/roles/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const name = rbacNameParam(c, "name");
    const deleted = await transact(deps.db, async (tx) => {
      if (!(await deleteRoleByName(tx, name))) abortTx("not_found");
      await audit(tx, "role.deleted", `role:${name}`, actor, reqMeta(c, deps.env));
      return { ok: true as const };
    });
    if ("error" in deleted) return c.json(err("not_found", "role not found"), 404);
    return c.json({ ok: true });
  });

  app.post("/v1/groups", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const body = GroupCreateRequestSchema.parse(await c.req.json());
    const createdAt = Date.now();
    const group = {
      id: uuidv7(),
      name: body.name,
      description: body.description ?? null,
      created_at: createdAt,
    };

    try {
      const created = await transact(deps.db, async (tx) => {
        if (await getGroupByName(tx, body.name)) abortTx("conflict");
        await insertGroup(tx, {
          id: group.id,
          name: group.name,
          description: group.description,
          createdAt,
        });
        await audit(tx, "group.created", `group:${body.name}`, actor, reqMeta(c, deps.env));
        return group;
      });
      if ("error" in created) {
        return c.json(err("conflict", "group already exists"), 409);
      }
      return c.json(groupDescriptor(created), 201);
    } catch (error) {
      if (isUniqueViolation(error)) {
        return c.json(err("conflict", "group already exists"), 409);
      }
      throw error;
    }
  });

  app.get("/v1/groups", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const query = RbacListQuerySchema.parse({
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
      sort: c.req.query("sort"),
      order: c.req.query("order"),
      q: c.req.query("q"),
    });
    const page = await queryGroups(deps.db, query);
    return c.json({ groups: page.rows.map(groupDescriptor), nextCursor: page.nextCursor });
  });

  app.delete("/v1/groups/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const name = rbacNameParam(c, "name");
    const deleted = await transact(deps.db, async (tx) => {
      if (!(await deleteGroupByName(tx, name))) abortTx("not_found");
      await audit(tx, "group.deleted", `group:${name}`, actor, reqMeta(c, deps.env));
      return { ok: true as const };
    });
    if ("error" in deleted) return c.json(err("not_found", "group not found"), 404);
    return c.json({ ok: true });
  });

  app.get("/v1/groups/:name/roles", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const name = rbacNameParam(c, "name");
    const group = await getGroupByName(deps.db, name);
    if (!group) return c.json(err("not_found", "group not found"), 404);
    return c.json({ group: name, roles: await listRolesForGroup(deps.db, group.id) });
  });

  app.put("/v1/groups/:name/roles/:role", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const name = rbacNameParam(c, "name");
    const roleName = rbacNameParam(c, "role");
    const assigned = await transact(deps.db, async (tx) => {
      const group = await getGroupByName(tx, name);
      const role = await getRoleByName(tx, roleName);
      if (!group || !role) abortTx("not_found");
      const inserted = await assignRoleToGroup(tx, group.id, role.id);
      if (inserted) {
        await audit(
          tx,
          "group.role.assigned",
          `group:${name} role:${roleName}`,
          actor,
          reqMeta(c, deps.env),
        );
      }
      return { ok: true as const };
    });
    if ("error" in assigned) return c.json(err("not_found", "group or role not found"), 404);
    return c.json({ ok: true });
  });

  app.delete("/v1/groups/:name/roles/:role", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const name = rbacNameParam(c, "name");
    const roleName = rbacNameParam(c, "role");
    const revoked = await transact(deps.db, async (tx) => {
      const group = await getGroupByName(tx, name);
      const role = await getRoleByName(tx, roleName);
      if (!group || !role) abortTx("not_found");
      if (!(await revokeRoleFromGroup(tx, group.id, role.id))) abortTx("not_found");
      await audit(
        tx,
        "group.role.revoked",
        `group:${name} role:${roleName}`,
        actor,
        reqMeta(c, deps.env),
      );
      return { ok: true as const };
    });
    if ("error" in revoked) {
      return c.json(err("not_found", "group role assignment not found"), 404);
    }
    return c.json({ ok: true });
  });

  app.get("/v1/users/resolve", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const identifier = IdentifierSchema.parse(c.req.query("identifier") ?? "");
    const resolved = await resolveUserIdentifier(deps, identifier);
    if (resolved.status === "email_not_verified") {
      return c.json(err("email_not_verified", "email address is not verified"), 403);
    }
    if (resolved.status !== "resolved") {
      return c.json(err("not_found", "user not found"), 404);
    }
    return c.json(userMetadata(deps, resolved.user));
  });

  app.get("/v1/users/:sub/roles", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const user = await resolvePathUser(deps, deps.db, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);
    return c.json({
      sub,
      roles: await listEffectiveRolesForUser(deps.db, user.id),
      directRoles: await listDirectRolesForUser(deps.db, user.id),
    });
  });

  app.put("/v1/users/:sub/roles/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const roleName = rbacNameParam(c, "name");
    const assigned = await transact(deps.db, async (tx) => {
      const user = await resolvePathUser(deps, tx, sub);
      const role = await getRoleByName(tx, roleName);
      if (!user || !role) abortTx("not_found");
      const inserted = await assignRoleToUser(tx, user.id, role.id);
      if (inserted) {
        await audit(tx, "user.role.assigned", `user:${sub} role:${roleName}`, actor, reqMeta(c, deps.env));
      }
      return { ok: true as const };
    });
    if ("error" in assigned) return c.json(err("not_found", "user or role not found"), 404);
    return c.json({ ok: true });
  });

  app.delete("/v1/users/:sub/roles/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const roleName = rbacNameParam(c, "name");
    const revoked = await transact(deps.db, async (tx) => {
      const user = await resolvePathUser(deps, tx, sub);
      const role = await getRoleByName(tx, roleName);
      if (!user || !role) abortTx("not_found");
      if (!(await revokeRoleFromUser(tx, user.id, role.id))) abortTx("not_found");
      await audit(tx, "user.role.revoked", `user:${sub} role:${roleName}`, actor, reqMeta(c, deps.env));
      return { ok: true as const };
    });
    if ("error" in revoked) {
      return c.json(err("not_found", "user role assignment not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "user.role.revoked",
      sub,
      actor,
      data: { role: roleName },
    });
    return c.json({ ok: true });
  });

  app.get("/v1/users/:sub/groups", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const user = await resolvePathUser(deps, deps.db, sub);
    if (!user) return c.json(err("not_found", "user not found"), 404);
    return c.json({ sub, groups: await listGroupsForUser(deps.db, user.id) });
  });

  app.put("/v1/users/:sub/groups/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const groupName = rbacNameParam(c, "name");
    const assigned = await transact(deps.db, async (tx) => {
      const user = await resolvePathUser(deps, tx, sub);
      const group = await getGroupByName(tx, groupName);
      if (!user || !group) abortTx("not_found");
      const inserted = await assignGroupToUser(tx, user.id, group.id);
      if (inserted) {
        await audit(tx, "user.group.assigned", `user:${sub} group:${groupName}`, actor, reqMeta(c, deps.env));
      }
      return { ok: true as const };
    });
    if ("error" in assigned) return c.json(err("not_found", "user or group not found"), 404);
    return c.json({ ok: true });
  });

  app.delete("/v1/users/:sub/groups/:name", async (c) => {
    if (!operatorAuthorized(c, deps)) {
      return c.json(err("unauthorized", "invalid operator token"), 401);
    }
    const sub = subParam(c);
    const groupName = rbacNameParam(c, "name");
    const revoked = await transact(deps.db, async (tx) => {
      const user = await resolvePathUser(deps, tx, sub);
      const group = await getGroupByName(tx, groupName);
      if (!user || !group) abortTx("not_found");
      if (!(await revokeGroupFromUser(tx, user.id, group.id))) abortTx("not_found");
      await audit(tx, "user.group.revoked", `user:${sub} group:${groupName}`, actor, reqMeta(c, deps.env));
      return { ok: true as const };
    });
    if ("error" in revoked) {
      return c.json(err("not_found", "user group assignment not found"), 404);
    }
    void emitSecurityEvent(deps, {
      type: "user.group.revoked",
      sub,
      actor,
      data: { group: groupName },
    });
    return c.json({ ok: true });
  });

  return app;
}
