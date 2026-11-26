import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  assignGroupToUser,
  assignRoleToGroup,
  assignRoleToUser,
  createDb,
  deleteGroupByName,
  deleteRoleByName,
  deleteUser,
  getGroupByName,
  getRoleByName,
  insertGroup,
  insertRole,
  insertUser,
  listDirectRolesForUser,
  listEffectiveRolesForUser,
  listGroups,
  listGroupsForUser,
  listRoles,
  listRolesForGroup,
  revokeGroupFromUser,
  revokeRoleFromGroup,
  revokeRoleFromUser,
} from "../src/index.js";

async function countRows(db: Awaited<ReturnType<typeof createDb>>, table: string): Promise<number> {
  return (await db.get<{ count: number }>(
    `SELECT CAST(count(*) AS integer) AS count FROM ${table}`,
  ))?.count ?? 0;
}

describe("RBAC roles, groups, inheritance, and cascades", () => {
  it("stores canonical role and group definitions with unique names", async () => {
    const db = await createDb(":memory:");
    try {
      await insertRole(db, { id: randomUUID(), name: "admin", description: " administrators ", createdAt: 1000 });
      await insertRole(db, { id: randomUUID(), name: "billing:read" });
      await insertGroup(db, { id: randomUUID(), name: "engineering", description: "Eng" });
      await insertGroup(db, { id: randomUUID(), name: "finance.team_1" });

      expect((await getRoleByName(db, "admin"))?.description).toBe(" administrators ");
      expect((await listRoles(db)).map((row) => row.name)).toEqual(["admin", "billing:read"]);
      expect((await getGroupByName(db, "engineering"))?.description).toBe("Eng");
      expect((await listGroups(db)).map((row) => row.name)).toEqual(["engineering", "finance.team_1"]);

      await expect(insertRole(db, { id: randomUUID(), name: "admin" })).rejects.toThrow();
      await expect(insertGroup(db, { id: randomUUID(), name: "engineering" })).rejects.toThrow();
      for (const invalid of ["Admin", "-admin", "", "a".repeat(65), "bad name"]) {
        await expect(insertRole(db, { id: randomUUID(), name: invalid })).rejects.toThrow();
        await expect(insertGroup(db, { id: randomUUID(), name: invalid })).rejects.toThrow();
      }
    } finally {
      await db.close();
    }
  });

  it("idempotently assigns direct roles and derives sorted deduplicated effective roles", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId });
      const roleIds = Object.fromEntries(
        await Promise.all(["viewer", "editor", "admin", "auditor"].map(async (name) => {
          const id = randomUUID();
          await insertRole(db, { id, name });
          return [name, id] as const;
        })),
      );
      const groupIds = Object.fromEntries(
        await Promise.all(["engineering", "finance"].map(async (name) => {
          const id = randomUUID();
          await insertGroup(db, { id, name });
          return [name, id] as const;
        })),
      );

      expect(await assignRoleToUser(db, userId, roleIds.viewer!)).toBe(true);
      expect(await assignRoleToUser(db, userId, roleIds.viewer!)).toBe(false);
      expect(await assignRoleToUser(db, userId, roleIds.editor!)).toBe(true);
      expect(await assignGroupToUser(db, userId, groupIds.engineering!)).toBe(true);
      expect(await assignGroupToUser(db, userId, groupIds.engineering!)).toBe(false);
      expect(await assignGroupToUser(db, userId, groupIds.finance!)).toBe(true);
      expect(await assignRoleToGroup(db, groupIds.engineering!, roleIds.admin!)).toBe(true);
      expect(await assignRoleToGroup(db, groupIds.engineering!, roleIds.admin!)).toBe(false);
      expect(await assignRoleToGroup(db, groupIds.engineering!, roleIds.editor!)).toBe(true);
      expect(await assignRoleToGroup(db, groupIds.finance!, roleIds.auditor!)).toBe(true);

      expect(await listDirectRolesForUser(db, userId)).toEqual(["editor", "viewer"]);
      expect(await listGroupsForUser(db, userId)).toEqual(["engineering", "finance"]);
      expect(await listRolesForGroup(db, groupIds.engineering!)).toEqual(["admin", "editor"]);
      expect(await listEffectiveRolesForUser(db, userId)).toEqual([
        "admin",
        "auditor",
        "editor",
        "viewer",
      ]);

      expect(await revokeRoleFromUser(db, userId, roleIds.viewer!)).toBe(true);
      expect(await revokeRoleFromUser(db, userId, roleIds.viewer!)).toBe(false);
      expect(await revokeRoleFromGroup(db, groupIds.finance!, roleIds.auditor!)).toBe(true);
      expect(await revokeGroupFromUser(db, userId, groupIds.finance!)).toBe(true);
      expect(await listEffectiveRolesForUser(db, userId)).toEqual(["admin", "editor"]);
    } finally {
      await db.close();
    }
  });

  it("cascades assignment rows when users, roles, or groups are deleted", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      const roleId = randomUUID();
      const groupId = randomUUID();
      await insertUser(db, { id: userId });
      await insertRole(db, { id: roleId, name: "admin" });
      await insertGroup(db, { id: groupId, name: "engineering" });
      await assignRoleToUser(db, userId, roleId);
      await assignGroupToUser(db, userId, groupId);
      await assignRoleToGroup(db, groupId, roleId);
      expect(await countRows(db, "user_roles")).toBe(1);
      expect(await countRows(db, "user_groups")).toBe(1);
      expect(await countRows(db, "group_roles")).toBe(1);

      expect(await deleteRoleByName(db, "admin")).toBe(true);
      expect(await countRows(db, "user_roles")).toBe(0);
      expect(await countRows(db, "group_roles")).toBe(0);
      expect(await countRows(db, "user_groups")).toBe(1);

      const replacementRoleId = randomUUID();
      await insertRole(db, { id: replacementRoleId, name: "editor" });
      await assignRoleToGroup(db, groupId, replacementRoleId);
      expect(await deleteGroupByName(db, "engineering")).toBe(true);
      expect(await countRows(db, "user_groups")).toBe(0);
      expect(await countRows(db, "group_roles")).toBe(0);

      await assignRoleToUser(db, userId, replacementRoleId);
      expect(await countRows(db, "user_roles")).toBe(1);
      expect(await deleteUser(db, userId)).toBe(true);
      expect(await countRows(db, "user_roles")).toBe(0);
    } finally {
      await db.close();
    }
  });
});
