import { Hono } from "hono";
import { ping } from "@komisar/db";
import type { AppDeps } from "../app.js";

const BUILD_VERSION = process.env.BUILD_VERSION ?? "0.1.0";

export function healthRoutes(deps: AppDeps) {
  const app = new Hono();

  app.get("/healthz", (c) =>
    c.json({
      status: "ok",
      service: "komisar-api",
      version: BUILD_VERSION,
      now: new Date().toISOString(),
    }),
  );

  app.get("/readyz", async (c) => {
    if (deps.isDraining?.()) {
      return c.json(
        {
          status: "draining",
          service: "komisar-api",
          version: BUILD_VERSION,
          db: "draining",
          now: new Date().toISOString(),
        },
        503,
      );
    }
    const db = (await ping(deps.db)) ? "up" : "down";
    return c.json(
      {
        status: db === "up" ? "ok" : "degraded",
        service: "komisar-api",
        version: BUILD_VERSION,
        db,
        now: new Date().toISOString(),
      },
      db === "up" ? 200 : 503,
    );
  });

  return app;
}
