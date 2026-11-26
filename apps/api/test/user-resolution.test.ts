import { describe, expect, it, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { getUserById, insertUser } from "@komisar/db";
import { pairwiseSubForUser, resolveUserBySub } from "../src/lib/user-resolution.js";
import { createTestHarness } from "./helpers.js";

describe("pairwise subject user resolution", () => {
  it("uses the O(1) indexed lookup for new rows without scanning users", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    const sub = pairwiseSubForUser(h, userId);
    await insertUser(h.db, { id: userId, pairwiseSub: sub });

    const allSpy = vi.spyOn(h.db, "all");
    const resolved = await resolveUserBySub(h, sub);

    expect(resolved?.id).toBe(userId);
    expect(resolved?.pairwise_sub).toBe(sub);
    expect(allSpy).not.toHaveBeenCalled();
    allSpy.mockRestore();
    await h.db.close();
  });

  it("falls back once for legacy null pairwise_sub rows, lazily backfills, then uses the index", async () => {
    const h = await createTestHarness();
    const legacyUserId = randomUUID();
    const otherLegacyUserId = randomUUID();
    const sub = pairwiseSubForUser(h, legacyUserId);
    await insertUser(h.db, { id: legacyUserId });
    await insertUser(h.db, { id: otherLegacyUserId });

    const allSpy = vi.spyOn(h.db, "all");
    const resolved = await resolveUserBySub(h, sub);

    expect(resolved?.id).toBe(legacyUserId);
    expect(resolved?.pairwise_sub).toBe(sub);
    expect(allSpy).toHaveBeenCalledTimes(1);
    expect((await getUserById(h.db, legacyUserId))?.pairwise_sub).toBe(sub);
    expect((await getUserById(h.db, otherLegacyUserId))?.pairwise_sub).toBeNull();

    allSpy.mockClear();
    const resolvedAgain = await resolveUserBySub(h, sub);
    expect(resolvedAgain?.id).toBe(legacyUserId);
    expect(allSpy).not.toHaveBeenCalled();
    allSpy.mockRestore();
    await h.db.close();
  });

  it("returns undefined for unknown subs without writing pairwise_sub values", async () => {
    const h = await createTestHarness();
    const userId = randomUUID();
    await insertUser(h.db, { id: userId });

    expect(await resolveUserBySub(h, "not-a-known-sub")).toBeUndefined();
    expect((await getUserById(h.db, userId))?.pairwise_sub).toBeNull();
    await h.db.close();
  });
});
