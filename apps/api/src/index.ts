import { serve } from "@hono/node-server";
import { loadEnv } from "@komisar/config";
import { createDb, pruneExpired } from "@komisar/db";
import { buildApp } from "./app.js";
import { ensureSigningKey } from "./lib/jwks.js";
import { initOtelMetrics } from "./lib/otel.js";

const env = loadEnv();
const db = await createDb(env.DATABASE_URL, { postgresPoolMax: env.DB_POOL_MAX, postgresSchema: env.DB_SCHEMA });
await ensureSigningKey(db, env.JWKS_ENCRYPTION_KEY, env.JWKS_ENCRYPTION_KEY_PREVIOUS);
await pruneExpired(db);

let draining = false;
const otel = await initOtelMetrics({ db, isDraining: () => draining });
const app = buildApp({ env, db, isDraining: () => draining });

let janitorTask: Promise<void> | null = null;
const runJanitor = () => {
  if (janitorTask || draining) return;
  janitorTask = (async () => {
    try {
      await pruneExpired(db);
    } catch (error) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "warn",
          service: "komisar-api",
          msg: "janitor_failed",
          error: error instanceof Error ? error.message : String(error),
        }),
      );
    }
  })().finally(() => {
    janitorTask = null;
  });
};

const janitor = setInterval(runJanitor, 60_000);
janitor.unref();

const server = serve(
  { fetch: app.fetch, port: env.PORT, hostname: "0.0.0.0" },
  (info) => {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "info",
        service: "komisar-api",
        msg: "listening",
        port: info.port,
        databaseDialect: db.dialect,
        database: db.inMemory ? ":memory:" : db.databasePath,
        issuer: env.API_ORIGIN,
        rpId: env.RP_ID,
        emailProvider: env.EMAIL_PROVIDER,
      }),
    );
  },
);

const closeServer = () =>
  new Promise<void>((resolve) => {
    server.close(() => resolve());
  });

const shutdown = async (signal: string) => {
  if (draining) return;
  draining = true;
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: "info",
      service: "komisar-api",
      msg: "shutting_down",
      signal,
    }),
  );
  clearInterval(janitor);
  await closeServer();
  if (janitorTask) await janitorTask;
  await otel.shutdown();
  await db.close();
  process.exit(0);
};

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
