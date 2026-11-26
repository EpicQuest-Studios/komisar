import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  createDb,
  getUserById,
  getUserByPairwiseSub,
  insertUser,
  updateUserPairwiseSub,
  updateUserUsername,
} from "../src/index.js";

describe("pairwise subject storage", () => {
  it("stores optional unique pairwise_sub values and resolves them through the indexed lookup", async () => {
    const db = await createDb(":memory:");
    try {
      await insertUser(db, { id: "user-a", pairwiseSub: "sub-a" });
      await insertUser(db, { id: "user-b" });

      const indexed = await getUserByPairwiseSub(db, "sub-a");
      expect(indexed?.id).toBe("user-a");
      expect(indexed?.pairwise_sub).toBe("sub-a");
      expect((await getUserById(db, "user-b"))?.pairwise_sub).toBeNull();
      expect(await getUserByPairwiseSub(db, "missing-sub")).toBeUndefined();

      expect(await updateUserPairwiseSub(db, "user-b", "sub-b")).toBe(true);
      expect((await getUserByPairwiseSub(db, "sub-b"))?.id).toBe("user-b");
      expect(await updateUserPairwiseSub(db, "missing-user", "sub-c")).toBe(false);
      await expect(insertUser(db, { id: "user-c", pairwiseSub: "sub-a" })).rejects.toThrow();
    } finally {
      await db.close();
    }
  });

  it("idempotently migrates legacy SQLite users tables and preserves lookups across reopen", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "komisar-pairwise-migration-"));
    try {
      const file = path.join(dir, "legacy.db");
      const legacy = new DatabaseSync(file);
      legacy.exec("CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, email_verified_at INTEGER, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL)");
      legacy.prepare("INSERT INTO users (id, created_at) VALUES (?, ?)").run("legacy-user", 1);
      legacy.close();

      const db = await createDb(file);
      try {
        const columns = await db.all<{ name: string }>("PRAGMA table_info(users)");
        expect(columns.map((column) => column.name)).toEqual(
          expect.arrayContaining(["username", "pairwise_sub"]),
        );

        expect((await getUserById(db, "legacy-user"))?.pairwise_sub).toBeNull();
        expect(await updateUserPairwiseSub(db, "legacy-user", "legacy-sub")).toBe(true);
        expect((await getUserByPairwiseSub(db, "legacy-sub"))?.id).toBe("legacy-user");
        expect(await updateUserUsername(db, "legacy-user", "legacy")).toBe(true);
        await insertUser(db, { id: "new-user", pairwiseSub: "new-sub" });
      } finally {
        await db.close();
      }

      const reopened = await createDb(file);
      try {
        expect((await getUserByPairwiseSub(reopened, "legacy-sub"))?.id).toBe("legacy-user");
        expect((await getUserByPairwiseSub(reopened, "new-sub"))?.id).toBe("new-user");
      } finally {
        await reopened.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
