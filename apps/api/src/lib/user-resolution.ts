import { derivePairwiseSub, userIdBytes } from "@komisar/crypto";
import {
  getUserByPairwiseSub,
  listUsers,
  updateUserPairwiseSub,
  type Db,
  type UserRow,
} from "@komisar/db";
import type { AppDeps } from "../app.js";

export function pairwiseSubForUser(deps: AppDeps, userId: string): string {
  return derivePairwiseSub(
    deps.env.APP_SUB_PEPPER,
    deps.env.CLIENT_ID,
    userIdBytes(userId),
  );
}

export async function resolveUserBySubInDb(
  deps: AppDeps,
  db: Db,
  sub: string,
): Promise<UserRow | undefined> {
  const indexed = await getUserByPairwiseSub(db, sub);
  if (indexed) return indexed;

  for (const candidate of await listUsers(db)) {
    if (candidate.pairwise_sub !== null) continue;
    if (pairwiseSubForUser(deps, candidate.id) !== sub) continue;
    if (await updateUserPairwiseSub(db, candidate.id, sub)) {
      return { ...candidate, pairwise_sub: sub };
    }
  }
  return undefined;
}

export async function resolveUserBySub(deps: AppDeps, sub: string): Promise<UserRow | undefined> {
  return resolveUserBySubInDb(deps, deps.db, sub);
}
