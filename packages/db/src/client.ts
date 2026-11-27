import fs from "node:fs";
import path from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";
import { DatabaseSync } from "node:sqlite";
import type { SQLInputValue } from "node:sqlite";
import postgres from "postgres";
import { POSTGRES_SCHEMA_DDL, SQLITE_SCHEMA_DDL } from "./ddl.js";

export type DatabaseDialect = "sqlite" | "postgres";
export type SqlValue = SQLInputValue;

export interface RunResult {
  changes: number;
}

export interface Db {
  readonly dialect: DatabaseDialect;
  readonly databasePath: string;
  readonly inMemory: boolean;
  exec(sql: string): Promise<void>;
  run(sql: string, ...params: SqlValue[]): Promise<RunResult>;
  get<T>(sql: string, ...params: SqlValue[]): Promise<T | undefined>;
  all<T>(sql: string, ...params: SqlValue[]): Promise<T[]>;
  close(): Promise<void>;
}

export type Tx = Db;

export interface CreateDbOptions {
  postgresPoolMax?: number;
  postgresSchema?: string;
}

export const POSTGRES_ADVISORY_LOCKS = {
  schemaBootstrap: 1_946_430_001,
  jwksBootstrap: 1_946_430_002,
  janitor: 1_946_430_003,
} as const;

interface SqliteDbState extends Db {
  readonly dialect: "sqlite";
  readonly connection: DatabaseSync;
  txChain: Promise<void>;
  readonly txContext: AsyncLocalStorage<{ depth: number }>;
}

interface PostgresDbState extends Db {
  readonly dialect: "postgres";
  readonly sql: postgres.Sql;
  readonly txContext: AsyncLocalStorage<{ sql: postgres.TransactionSql }>;
}

interface PgColumn {
  name: string;
  type: number;
}

type PgResult = Record<string, unknown>[] & {
  count?: number | bigint;
  columns?: PgColumn[];
};

export function databaseDialectForUrl(databaseUrl: string): DatabaseDialect {
  return /^postgres(?:ql)?:\/\//i.test(databaseUrl) ? "postgres" : "sqlite";
}

export function isPostgresDatabaseUrl(databaseUrl: string): boolean {
  return databaseDialectForUrl(databaseUrl) === "postgres";
}

function resolveSqlitePath(databaseUrl: string): {
  sqlitePath: string;
  inMemory: boolean;
} {
  if (databaseUrl === ":memory:") {
    return { sqlitePath: databaseUrl, inMemory: true };
  }

  if (databaseUrl.startsWith("file:")) {
    const withoutScheme = databaseUrl.slice("file:".length);
    const [pathnamePart = "", query = ""] = withoutScheme.split("?", 2);
    if (pathnamePart === ":memory:" || query.includes("mode=memory")) {
      return { sqlitePath: databaseUrl, inMemory: true };
    }
    const decoded = decodeURIComponent(pathnamePart);
    if (!decoded) throw new Error("file: DATABASE_URL does not contain a database path");
    const resolved = path.resolve(decoded);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    return { sqlitePath: resolved, inMemory: false };
  }

  const resolved = path.resolve(databaseUrl);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  return { sqlitePath: resolved, inMemory: false };
}

function redactPostgresUrl(databaseUrl: string): string {
  try {
    const url = new URL(databaseUrl);
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return url.toString();
  } catch {
    return "postgres://<redacted>";
  }
}

function scanSql(
  sql: string,
  onNormalChar: (char: string) => string,
): string {
  let out = "";
  let state: "normal" | "single" | "double" | "lineComment" | "blockComment" = "normal";

  for (let i = 0; i < sql.length; i++) {
    const char = sql[i]!;
    const next = sql[i + 1];

    if (state === "normal") {
      if (char === "'") {
        state = "single";
        out += char;
        continue;
      }
      if (char === '"') {
        state = "double";
        out += char;
        continue;
      }
      if (char === "-" && next === "-") {
        state = "lineComment";
        out += char + next;
        i++;
        continue;
      }
      if (char === "/" && next === "*") {
        state = "blockComment";
        out += char + next;
        i++;
        continue;
      }
      out += onNormalChar(char);
      continue;
    }

    out += char;
    if (state === "single") {
      if (char === "'" && next === "'") {
        out += next;
        i++;
      } else if (char === "'") {
        state = "normal";
      }
    } else if (state === "double") {
      if (char === '"' && next === '"') {
        out += next;
        i++;
      } else if (char === '"') {
        state = "normal";
      }
    } else if (state === "lineComment") {
      if (char === "\n") state = "normal";
    } else if (state === "blockComment" && char === "*" && next === "/") {
      out += next;
      i++;
      state = "normal";
    }
  }
  return out;
}

function toPostgresPlaceholders(query: string): string {
  let parameter = 0;
  return scanSql(query, (char) => {
    if (char !== "?") return char;
    parameter += 1;
    return `$${parameter}`;
  });
}

function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  const statementTerminator = "\u0000";
  for (const char of scanSql(sql, (c) => (c === ";" ? statementTerminator : c))) {
    if (char !== statementTerminator) {
      current += char;
      continue;
    }
    const trimmed = current.trim();
    if (trimmed) statements.push(trimmed);
    current = "";
  }
  const trimmed = current.trim();
  if (trimmed) statements.push(trimmed);
  return statements;
}

function normalizePgRows(result: PgResult): Record<string, unknown>[] {
  const bigintColumns = (result.columns ?? []).filter((column) => column.type === 20);
  if (bigintColumns.length === 0) return result;
  for (const row of result) {
    for (const column of bigintColumns) {
      const value = row[column.name];
      if (typeof value === "bigint") {
        row[column.name] = Number(value);
      } else if (typeof value === "string" && /^-?\d+$/.test(value)) {
        row[column.name] = Number(value);
      }
    }
  }
  return result;
}

function pgParam(value: SqlValue): postgres.SerializableParameter {
  if (ArrayBuffer.isView(value)) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  return value;
}

async function executePg(
  sql: postgres.Sql | postgres.TransactionSql,
  query: string,
  params: SqlValue[],
): Promise<PgResult> {
  const result = (await sql.unsafe(
    toPostgresPlaceholders(query),
    params.map(pgParam),
  )) as unknown as PgResult;
  normalizePgRows(result);
  return result;
}

function createPostgresFacade(
  root: Pick<PostgresDbState, "databasePath" | "inMemory" | "sql" | "txContext">,
  sql: postgres.Sql | postgres.TransactionSql,
): Db {
  return {
    dialect: "postgres",
    databasePath: root.databasePath,
    inMemory: root.inMemory,
    sql: root.sql,
    txContext: root.txContext,
    async exec(query) {
      for (const statement of splitSqlStatements(query)) {
        await executePg(sql, statement, []);
      }
    },
    async run(query, ...params) {
      const result = await executePg(sql, query, params);
      return { changes: Number(result.count ?? result.length ?? 0) };
    },
    async get<T>(query: string, ...params: SqlValue[]): Promise<T | undefined> {
      const result = await executePg(sql, query, params);
      return result[0] as T | undefined;
    },
    async all<T>(query: string, ...params: SqlValue[]): Promise<T[]> {
      const result = await executePg(sql, query, params);
      return Array.from(result) as T[];
    },
    async close() {},
  } as Db & Pick<PostgresDbState, "sql" | "txContext">;
}

function createSqliteDb(databaseUrl: string): Db {
  const { sqlitePath, inMemory } = resolveSqlitePath(databaseUrl);
  const connection = new DatabaseSync(sqlitePath, {
    timeout: 5000,
    enableForeignKeyConstraints: true,
  });

  connection.exec("PRAGMA journal_mode = WAL;");
  connection.exec("PRAGMA foreign_keys = ON;");
  connection.exec("PRAGMA busy_timeout = 5000;");
  connection.exec(SQLITE_SCHEMA_DDL);
  ensureSqliteCredentialColumns(connection);

  const db: SqliteDbState = {
    dialect: "sqlite",
    connection,
    databasePath: sqlitePath,
    inMemory,
    txChain: Promise.resolve(),
    txContext: new AsyncLocalStorage<{ depth: number }>(),
    async exec(sql) {
      connection.exec(sql);
    },
    async run(sql, ...params) {
      const result = connection.prepare(sql).run(...params);
      return { changes: Number(result.changes) };
    },
    async get<T>(sql: string, ...params: SqlValue[]): Promise<T | undefined> {
      return connection.prepare(sql).get(...params) as T | undefined;
    },
    async all<T>(sql: string, ...params: SqlValue[]): Promise<T[]> {
      return connection.prepare(sql).all(...params) as T[];
    },
    async close() {
      if (connection.isOpen) connection.close();
    },
  };
  return db;
}

// Idempotent additive upgrades for databases created before a column existed.
// CREATE TABLE IF NOT EXISTS never retrofits columns, so existing files and
// clusters receive them here while fresh databases already have them.
function ensureSqliteCredentialColumns(connection: DatabaseSync): void {
  const credentialColumns = connection
    .prepare("PRAGMA table_info(webauthn_credentials)")
    .all() as { name: string }[];
  if (!credentialColumns.some((column) => column.name === "last_used_at")) {
    connection.exec("ALTER TABLE webauthn_credentials ADD COLUMN last_used_at INTEGER");
  }

  const userColumns = connection
    .prepare("PRAGMA table_info(users)")
    .all() as { name: string }[];
  if (!userColumns.some((column) => column.name === "username")) {
    connection.exec("ALTER TABLE users ADD COLUMN username TEXT");
  }
  connection.exec("CREATE UNIQUE INDEX IF NOT EXISTS users_username_idx ON users (username)");
  if (!userColumns.some((column) => column.name === "pairwise_sub")) {
    connection.exec("ALTER TABLE users ADD COLUMN pairwise_sub TEXT");
  }
  connection.exec("CREATE UNIQUE INDEX IF NOT EXISTS users_pairwise_sub_idx ON users (pairwise_sub)");
}

async function bootstrapPostgresSchema(sql: postgres.Sql, expectedSchema: string): Promise<void> {
  const reserved = await sql.reserve();
  let locked = false;
  let primaryError: unknown;
  try {
    await reserved.unsafe("SELECT pg_advisory_lock(CAST($1 AS bigint))", [
      POSTGRES_ADVISORY_LOCKS.schemaBootstrap,
    ]);
    locked = true;
    // Refuse to create anything unless tables would land in the schema the
    // operator configured: CREATE statements resolve into the first schema on
    // the user's search_path, so a misconfigured user could otherwise create
    // (or worse, silently reuse) tables in a shared schema such as public.
    const schemaRows = await reserved.unsafe("SELECT current_schema() AS name");
    const actualSchema = (schemaRows[0] as { name?: string } | undefined)?.name;
    if (actualSchema !== expectedSchema) {
      throw new Error(
        `PostgreSQL schema mismatch: current_schema() is '${actualSchema ?? "unknown"}' but the configured schema is '${expectedSchema}'. Fix the database user's search_path or the DB_SCHEMA setting before starting.`,
      );
    }
    for (const statement of splitSqlStatements(POSTGRES_SCHEMA_DDL)) {
      await reserved.unsafe(statement);
    }
    await reserved.unsafe(
      "ALTER TABLE webauthn_credentials ADD COLUMN IF NOT EXISTS last_used_at BIGINT",
    );
    await reserved.unsafe(
      "ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT UNIQUE",
    );
    await reserved.unsafe(
      "ALTER TABLE users ADD COLUMN IF NOT EXISTS pairwise_sub TEXT UNIQUE",
    );
  } catch (error) {
    primaryError = error;
  } finally {
    if (locked) {
      try {
        await reserved.unsafe("SELECT pg_advisory_unlock(CAST($1 AS bigint))", [
          POSTGRES_ADVISORY_LOCKS.schemaBootstrap,
        ]);
      } catch (unlockError) {
        primaryError ??= unlockError;
      }
    }
    reserved.release();
  }
  if (primaryError) throw primaryError;
}

async function createPostgresDb(
  databaseUrl: string,
  opts: CreateDbOptions,
): Promise<Db> {
  const sql = postgres(databaseUrl, {
    max: opts.postgresPoolMax ?? 10,
    connection: { application_name: "komisar" },
    onnotice: false,
  });

  const state: PostgresDbState = {
    dialect: "postgres",
    sql,
    databasePath: redactPostgresUrl(databaseUrl),
    inMemory: false,
    txContext: new AsyncLocalStorage<{ sql: postgres.TransactionSql }>(),
    async exec(query) {
      for (const statement of splitSqlStatements(query)) {
        await executePg(sql, statement, []);
      }
    },
    async run(query, ...params) {
      const result = await executePg(sql, query, params);
      return { changes: Number(result.count ?? result.length ?? 0) };
    },
    async get<T>(query: string, ...params: SqlValue[]): Promise<T | undefined> {
      const result = await executePg(sql, query, params);
      return result[0] as T | undefined;
    },
    async all<T>(query: string, ...params: SqlValue[]): Promise<T[]> {
      const result = await executePg(sql, query, params);
      return Array.from(result) as T[];
    },
    async close() {
      await sql.end({ timeout: 5 });
    },
  };

  try {
    await bootstrapPostgresSchema(sql, opts.postgresSchema ?? "public");
  } catch (error) {
    await sql.end({ timeout: 5 }).catch(() => {});
    throw error;
  }
  return state;
}

export async function createDb(
  databaseUrl: string,
  opts: CreateDbOptions = {},
): Promise<Db> {
  if (databaseDialectForUrl(databaseUrl) === "postgres") {
    return createPostgresDb(databaseUrl, opts);
  }
  return createSqliteDb(databaseUrl);
}

function enqueueSqliteTransaction<T>(db: SqliteDbState, task: () => Promise<T>): Promise<T> {
  const result = db.txChain.then(task, task);
  db.txChain = result.then(
    () => {},
    () => {},
  );
  return result;
}

async function withSqliteTx<T>(db: SqliteDbState, fn: (tx: Db) => T | Promise<T>): Promise<T> {
  const existing = db.txContext.getStore();
  if (existing) {
    const savepoint = `komisar_tx_${existing.depth}`;
    await db.exec(`SAVEPOINT ${savepoint}`);
    existing.depth += 1;
    try {
      const result = await fn(db);
      await db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      return result;
    } catch (error) {
      try {
        await db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}`);
        await db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      } catch {}
      throw error;
    } finally {
      existing.depth -= 1;
    }
  }

  return enqueueSqliteTransaction(db, async () => {
    await db.exec("BEGIN IMMEDIATE");
    const context = { depth: 1 };
    try {
      const result = await db.txContext.run(context, () => fn(db));
      await db.exec("COMMIT");
      return result;
    } catch (error) {
      try {
        await db.exec("ROLLBACK");
      } catch {}
      throw error;
    }
  });
}

async function withPostgresTx<T>(db: PostgresDbState, fn: (tx: Db) => T | Promise<T>): Promise<T> {
  const existing = db.txContext.getStore();
  if (existing) {
    return existing.sql.savepoint(async (savepointSql) => {
      const tx = createPostgresFacade(db, savepointSql);
      return db.txContext.run({ sql: savepointSql }, () => fn(tx));
    });
  }

  return db.sql.begin(async (transactionSql) => {
    const tx = createPostgresFacade(db, transactionSql);
    return db.txContext.run({ sql: transactionSql }, () => fn(tx));
  });
}

export async function withTx<T>(db: Db, fn: (tx: Db) => T | Promise<T>): Promise<T> {
  if (db.dialect === "postgres") return withPostgresTx(db as PostgresDbState, fn);
  return withSqliteTx(db as SqliteDbState, fn);
}

export async function pgAdvisoryXactLock(db: Db, key: number): Promise<void> {
  if (db.dialect !== "postgres") return;
  await db.get("SELECT pg_advisory_xact_lock(CAST(? AS bigint))", key);
}

export async function ping(db: Db): Promise<boolean> {
  try {
    return (await db.get<{ one: number }>("SELECT 1 AS one"))?.one === 1;
  } catch {
    return false;
  }
}
