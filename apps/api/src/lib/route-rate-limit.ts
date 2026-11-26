import type { Context } from "hono";
import type { AppDeps } from "../app.js";
import { reqMeta } from "./audit.js";

export async function rateLimitExceeded(
  deps: AppDeps,
  c: Context,
  buckets: { key: string; limit: number; windowSeconds: number; perIp?: boolean }[],
): Promise<boolean> {
  const limiter = deps.rateLimiter;
  if (!limiter) return false;
  const ip = reqMeta(c, deps.env).ip ?? "unknown";
  for (const bucket of buckets) {
    const remaining = await limiter.check(
      bucket.perIp === false ? `acct:${bucket.key}` : `${ip}:${bucket.key}`,
      bucket.limit,
      bucket.windowSeconds,
    );
    if (remaining < 0) return true;
  }
  return false;
}
