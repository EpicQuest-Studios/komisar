import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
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
      expect(row?.algorithm).toBe("scrypt");
      expect(row?.created_at).toBe(1000);
      expect(row?.updated_at).toBe(2000);
      expect(await deletePasswordCredentialByUserId(db, "user-a")).toBe(true);
      expect(await getPasswordCredentialByUserId(db, "user-a")).toBeUndefined();
    } finally {
      await db.close();
    }
  });

  it("idempotently migrates pre-username SQLite databases", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "komisar-db-migration-"));
    try {
      const file = path.join(dir, "old.db");
      const legacy = new DatabaseSync(file);
      legacy.exec("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, email_verified_at INTEGER, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL)");
      legacy.prepare("INSERT INTO users (id, created_at) VALUES (?, ?)").run("legacy-user", 1);
      legacy.close();

      const db = await createDb(file);
      try {
        await updateUserUsername(db, "legacy-user", "legacy");
        expect((await getUserByUsername(db, "legacy"))?.id).toBe("legacy-user");
        await insertUser(db, { id: "other-user" });
        await expect(updateUserUsername(db, "other-user", "legacy")).rejects.toThrow();
      } finally {
        await db.close();
      }
      const reopened = await createDb(file);
      expect((await getUserByUsername(reopened, "legacy"))?.id).toBe("legacy-user");
      await reopened.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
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
