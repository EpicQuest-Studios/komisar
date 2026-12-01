import type postgres from "postgres";
import type {
  DatabaseMetadata,
  SqlConnection,
  SqlDataSource,
} from "@epicquest-studios/schema-reconciler-core";

/**
 * postgres.js → the reconciler's SqlDataSource SPI: each connect() reserves
 * one dedicated session from the shared pool; autoCommit toggling is plain
 * BEGIN/COMMIT on that session. The engine may also BEGIN directly via
 * execute() (scratch savepoint setup), so close() always issues a defensive
 * ROLLBACK before the session returns to the pool.
 */
export class PostgresJsDataSource implements SqlDataSource {
  constructor(private readonly sql: postgres.Sql) {}

  async connect(): Promise<SqlConnection> {
    return new PostgresJsConnection(await this.sql.reserve());
  }
}

class PostgresJsConnection implements SqlConnection {
  private autoCommit = true;

  constructor(private readonly conn: postgres.ReservedSql) {}

  async metadata(): Promise<DatabaseMetadata> {
    const rows = await this.conn.unsafe(
      "SELECT current_setting('server_version_num')::int / 10000 AS major",
    );
    return {
      databaseProductName: "PostgreSQL",
      databaseMajorVersion: Number(rows[0]?.major ?? 0),
    };
  }

  async execute(sql: string): Promise<void> {
    await this.conn.unsafe(sql);
    // The engine may drive transactions through execute() directly —
    // keep the tracked state in sync or commit()/rollback() emit
    // redundant statements (25001/25P01 warnings on every boot).
    // ROLLBACK TO SAVEPOINT is NOT a transaction end: misreading it
    // leaves commit() a no-op and the whole apply rolls back on release.
    const normalized = sql.trimStart().toUpperCase();
    if (/^(BEGIN|START TRANSACTION)\b/.test(normalized)) this.autoCommit = false;
    else if (/^(COMMIT|END|ABORT)\b/.test(normalized) || /^ROLLBACK\b(?![\s\S]*\bTO\b)/.test(normalized))
      this.autoCommit = true;
  }

  query<R = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<R[]> {
    return this.conn.unsafe(sql, params as never[] | undefined) as Promise<R[]>;
  }

  getAutoCommit(): boolean {
    return this.autoCommit;
  }

  async setAutoCommit(on: boolean): Promise<void> {
    if (on === this.autoCommit) return;
    await this.conn.unsafe(on ? "COMMIT" : "BEGIN");
    this.autoCommit = on;
  }

  async commit(): Promise<void> {
    if (this.autoCommit) return;
    await this.conn.unsafe("COMMIT");
    this.autoCommit = true;
  }

  async rollback(): Promise<void> {
    if (this.autoCommit) return;
    await this.conn.unsafe("ROLLBACK");
    this.autoCommit = true;
  }

  async close(): Promise<void> {
    try {
      if (!this.autoCommit) await this.conn.unsafe("ROLLBACK").catch(() => {});
    } finally {
      this.conn.release();
    }
  }
}
