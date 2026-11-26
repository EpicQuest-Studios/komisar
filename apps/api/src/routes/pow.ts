import { Hono } from "hono";
import type { AppDeps } from "../app.js";
import { issuePowChallenge } from "../lib/pow.js";

const err = (code: string, message: string) => ({ error: { code, message } });

export function powRoutes(deps: AppDeps) {
  const app = new Hono();

  // Issue a single-use proof-of-work challenge. Clients normally never need to
  // call this directly: protected endpoints embed a fresh challenge in their
  // 403 pow_required/pow_invalid error envelopes. It exists for prefetch
  // parallelism and non-SDK clients.
  app.post("/v1/pow/challenge", async (c) => {
    if (!deps.env.POW_ENABLED) {
      return c.json(err("feature_disabled", "proof-of-work protection is disabled"), 403);
    }
    return c.json(await issuePowChallenge(deps), 201);
  });

  return app;
}
