import type { Context } from "hono";
import { safeEqual } from "@komisar/crypto";
import type { AppDeps } from "../app.js";

export interface OperatorAuthentication {
  authorized: boolean;
}

/**
 * Server-to-server operator authentication: the management surface
 * (users/roles/groups/invites/audit/stats/credentials/metrics) accepts
 * `Authorization: Bearer <OPERATOR_TOKEN>` checked in constant time. The
 * relying-party CLIENT_ID/CLIENT_SECRET pair does not authorize these
 * endpoints. The token itself is never logged or echoed.
 */
export function authenticateOperator(c: Context, deps: AppDeps): OperatorAuthentication {
  const header = c.req.header("authorization");
  const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : undefined;
  return {
    authorized:
      token !== undefined &&
      safeEqual(Buffer.from(token, "utf8"), Buffer.from(deps.env.OPERATOR_TOKEN, "utf8")),
  };
}
