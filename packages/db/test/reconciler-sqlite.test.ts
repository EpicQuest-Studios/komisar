import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { PolicyViolationException } from "@epicquest-studios/schema-reconciler-core";
import { createDb, NonClosingSqliteDataSource } from "../src/index.js";

function tmpFile(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "komisar-reconciler-sqlite-"));
  return path.join(dir, "test.db");
}

async function tableNames(db: { all<T>(sql: string): Promise<T[]> }): Promise<string[]> {
  const rows = await db.all<{ name: string }>(
    "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
  );
  return rows.map((row) => row.name);
}

describe("NonClosingSqliteDataSource", () => {
  it("connect() wraps the shared DatabaseSync and reports SQLite metadata", async () => {
    const database = new DatabaseSync(":memory:");
    try {
      const conn = await new NonClosingSqliteDataSource(database).connect();
      const meta = await conn.metadata();
      expect(meta.databaseProductName).toBe("SQLite");
      expect((meta as { sqliteVersion?: string }).sqliteVersion).toMatch(/^3\./);
      expect(conn.getAutoCommit()).toBe(true);
      await conn.close();
      expect(database.isOpen).toBe(true);
    } finally {
      database.close();
    }
  });

  it("close() rolls back an open transaction but leaves the DatabaseSync open", async () => {
    const database = new DatabaseSync(":memory:");
    try {
      const conn = await new NonClosingSqliteDataSource(database).connect();
      await conn.execute("BEGIN IMMEDIATE");
      await conn.execute("CREATE TABLE transient_t (id INTEGER)");
      await conn.close();

      expect(database.isOpen).toBe(true);
      const row = database
        .prepare("SELECT name FROM sqlite_schema WHERE name = 'transient_t'")
        .get();
      expect(row).toBeUndefined();
    } finally {
      database.close();
    }
  });

  it("close() flushes deferred scratch DETACHes", async () => {
    const database = new DatabaseSync(":memory:");
    try {
      const conn = await new NonClosingSqliteDataSource(database).connect();
      await conn.execute("ATTACH DATABASE ':memory:' AS scratch_ns");
      // deferDetach lives on SqliteConnection, outside the SqlConnection SPI.
      (conn as unknown as { deferDetach(schema: string): void }).deferDetach("scratch_ns");
      await conn.close();

      expect(database.isOpen).toBe(true);
      const schemas = database.prepare("PRAGMA database_list").all() as { name: string }[];
      expect(schemas.map((row) => row.name)).not.toContain("scratch_ns");
    } finally {
      database.close();
    }
  });
});

describe("SQLite schema reconciliation", () => {
  it("bootstraps a fresh :memory: database", async () => {
    const db = await createDb(":memory:");
    try {
      const tables = await tableNames(db);
      expect(tables).toContain("users");
      expect(tables).toContain("webauthn_credentials");
      expect(tables).toContain("audit_events");
      const index = await db.get<{ name: string }>(
        "SELECT name FROM sqlite_schema WHERE type = 'index' AND name = 'user_roles_role_idx'",
      );
      expect(index?.name).toBe("user_roles_role_idx");
    } finally {
      await db.close();
    }
  });

  it("bootstraps a fresh file-backed database", async () => {
    const file = tmpFile();
    const db = await createDb(file);
    try {
      expect(await tableNames(db)).toContain("users");
      await db.run(
        "INSERT INTO roles (id, name, created_at) VALUES (?, ?, ?)",
        "r1",
        "admin",
        1,
      );
    } finally {
      await db.close();
    }
    expect(fs.existsSync(file)).toBe(true);
  });

  it("re-opens an already-reconciled file without losing data", async () => {
    const file = tmpFile();
    const first = await createDb(file);
    await first.run(
      "INSERT INTO roles (id, name, created_at) VALUES (?, ?, ?)",
      "r1",
      "admin",
      1,
    );
    await first.close();

    const second = await createDb(`file:${file}`);
    try {
      const role = await second.get<{ id: string; name: string }>(
        "SELECT id, name FROM roles WHERE id = 'r1'",
      );
      expect(role).toEqual({ id: "r1", name: "admin" });
    } finally {
      await second.close();
    }
  });

  it("converges an older schema additively without losing rows", async () => {
    const file = tmpFile();
    // An older deployment: users lacks email_verified_at, audit_events lacks
    // its created_at index, and most tables do not exist yet.
    const raw = new DatabaseSync(file);
    raw.exec(`CREATE TABLE users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE,
      pairwise_sub TEXT UNIQUE,
      email TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'active',
      created_at INTEGER NOT NULL
    );
    CREATE TABLE audit_events (
      id TEXT PRIMARY KEY,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT,
      ip TEXT,
      ua TEXT,
      created_at INTEGER NOT NULL
    );`);
    raw.exec(
      "INSERT INTO users (id, username, created_at) VALUES ('u1', 'alice', 1)",
    );
    raw.exec(
      "INSERT INTO audit_events (id, actor, action, created_at) VALUES ('e1', 'sys', 'boot', 2)",
    );
    raw.close();

    const db = await createDb(file);
    try {
      const columns = await db.all<{ name: string }>(
        "SELECT name FROM pragma_table_info('users')",
      );
      expect(columns.map((column) => column.name)).toContain("email_verified_at");
      const index = await db.get<{ name: string }>(
        "SELECT name FROM sqlite_schema WHERE type = 'index' AND name = 'audit_events_created_idx'",
      );
      expect(index?.name).toBe("audit_events_created_idx");
      expect(await tableNames(db)).toContain("webauthn_credentials");

      const user = await db.get<{ username: string; email_verified_at: number | null }>(
        "SELECT username, email_verified_at FROM users WHERE id = 'u1'",
      );
      expect(user).toEqual({ username: "alice", email_verified_at: null });
      const audit = await db.get<{ action: string }>(
        "SELECT action FROM audit_events WHERE id = 'e1'",
      );
      expect(audit?.action).toBe("boot");
    } finally {
      await db.close();
    }
  });

  it("rejects destructive convergence under the default policy instead of dropping data", async () => {
    const file = tmpFile();
    // A drifted deployment: users carries a column the desired state no
    // longer has — an unexpected column on an expected table is a
    // table-shape conflict the default policy maps to FAIL.
    const raw = new DatabaseSync(file);
    raw.exec(`CREATE TABLE users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE,
      pairwise_sub TEXT UNIQUE,
      email TEXT UNIQUE,
      email_verified_at INTEGER,
      status TEXT NOT NULL DEFAULT 'active',
      legacy_field TEXT,
      created_at INTEGER NOT NULL
    );`);
    raw.exec(
      "INSERT INTO users (id, username, legacy_field, created_at) VALUES ('u1', 'alice', 'keep', 1)",
    );
    raw.close();

    await expect(createDb(file)).rejects.toThrowError(PolicyViolationException);

    const check = new DatabaseSync(file);
    try {
      const row = check
        .prepare("SELECT username, legacy_field FROM users WHERE id = 'u1'")
        .get() as { username: string; legacy_field: string } | undefined;
      expect(row).toEqual({ username: "alice", legacy_field: "keep" });
    } finally {
      check.close();
    }
  });
});
