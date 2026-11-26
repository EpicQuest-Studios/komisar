import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { UserRow } from "@komisar/db";
import type { AppDeps } from "../app.js";
import { loadPublicJwks } from "./jwks.js";
import { resolveUserBySub } from "./user-resolution.js";

export type BearerIdTokenAuthentication =
  | { status: "none" }
  | { status: "invalid" }
  | { status: "authenticated"; user: UserRow; claims: JWTPayload };

export async function authenticateBearerIdToken(
  deps: AppDeps,
  authorization: string | undefined,
): Promise<BearerIdTokenAuthentication> {
  if (!authorization) return { status: "none" };
  if (!authorization.startsWith("Bearer ")) return { status: "none" };
  const token = authorization.slice("Bearer ".length).trim();
  if (!token) return { status: "invalid" };

  try {
    const keys = await loadPublicJwks(deps.db);
    const jwks = createLocalJWKSet({ keys });
    const { payload } = await jwtVerify(token, jwks, {
      issuer: deps.env.API_ORIGIN,
      audience: deps.env.CLIENT_ID,
      algorithms: ["ES256"],
    });
    if (!payload.sub) return { status: "invalid" };
    const user = await resolveUserBySub(deps, payload.sub);
    if (!user || user.status !== "active") return { status: "invalid" };
    return { status: "authenticated", user, claims: payload };
  } catch {
    return { status: "invalid" };
  }
}
