import { describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import {
  createDb,
  deletePasswordCredentialByUserId,
  getPasswordCredentialByUserId,
  getUserByUsername,
  insertUser,
  listUsers,
  pruneExpired,
  updateUserUsername,
  upsertPasswordCredential,
} from "../src/index.js";

describe("username and password credential storage", () => {
  it("stores unique usernames and password credentials with upsert semantics", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "user-a", username: "alice" });
      await insertUser(db, { id: "user-b", username: "bob" });
      expect((await getUserByUsername(db, "alice"))?.id).toBe("user-a");
      await expect(insertUser(db, { id: "user-c", username: "alice" })).rejects.toThrow();
      expect(await updateUserUsername(db, "user-b", "robert")).toBe(true);
      expect((await getUserByUsername(db, "robert"))?.id).toBe("user-b");

      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "user-a",
        passwordHash: "hash-1",
        createdAt: 1000,
        updatedAt: 1000,
      });
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "user-a",
        passwordHash: "hash-2",
        updatedAt: 2000,
      });
      const row = await getPasswordCredentialByUserId(db, "user-a");
      expect(row?.password_hash).toBe("hash-2");
      expect(row?.algorithm).toBe("argon2id");
      expect(row?.created_at).toBe(1000);
      expect(row?.updated_at).toBe(2000);
      expect(await deletePasswordCredentialByUserId(db, "user-a")).toBe(true);
      expect(await getPasswordCredentialByUserId(db, "user-a")).toBeUndefined();
    } finally {
      await db.close();
    }
  });

  it("does not prune password-only users as orphan users", async () => {
    const db = await createDb(":memory:");
    try {
      const old = Date.now() - 2 * 24 * 60 * 60 * 1000;
      await insertUser(db, { id: "password-only", createdAt: old });
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId: "password-only",
        passwordHash: "hash",
      });
      const report = await pruneExpired(db, Date.now());
      expect(report.orphanUsers).toBe(0);
      expect((await listUsers(db)).map((user) => user.id)).toContain("password-only");
    } finally {
      await db.close();
    }
  });
});
