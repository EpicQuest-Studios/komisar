import { describe, expect, it } from "vitest";
import {
  createDb,
  getUserById,
  getUserByPairwiseSub,
  insertUser,
  updateUserPairwiseSub,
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
});
