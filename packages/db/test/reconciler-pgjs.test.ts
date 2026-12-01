import { describe, expect, it } from "vitest";
import type postgres from "postgres";
import type { SqlConnection } from "@epicquest-studios/schema-reconciler-core";
import { PostgresJsDataSource } from "../src/index.js";

interface UnsafeCall {
  sql: string;
  params: readonly unknown[] | undefined;
}

class FakeReservedSql {
  readonly calls: UnsafeCall[] = [];
  released = false;
  failRollback = false;
  rows: Record<string, unknown>[] = [];

  unsafe(sql: string, params?: readonly unknown[]): Promise<Record<string, unknown>[]> {
    this.calls.push({ sql, params });
    if (this.failRollback && /^\s*ROLLBACK\s*$/i.test(sql)) {
      return Promise.reject(new Error("connection lost"));
    }
    if (/server_version_num/.test(sql)) return Promise.resolve([{ major: 18 }]);
    return Promise.resolve(this.rows);
  }

  statements(): string[] {
    return this.calls.map((call) => call.sql);
  }

  release(): void {
    this.released = true;
  }
}

class FakeSql {
  readonly reserved = new FakeReservedSql();
  reserveCount = 0;

  reserve(): Promise<FakeReservedSql> {
    this.reserveCount += 1;
    return Promise.resolve(this.reserved);
  }
}

async function harness(): Promise<{
  sql: FakeSql;
  conn: SqlConnection;
  reserved: FakeReservedSql;
}> {
  const sql = new FakeSql();
  const ds = new PostgresJsDataSource(sql as unknown as postgres.Sql);
  const conn = await ds.connect();
  return { sql, conn, reserved: sql.reserved };
}

describe("PostgresJsDataSource", () => {
  it("reserves one dedicated session per connect()", async () => {
    const { sql, conn, reserved } = await harness();
    expect(sql.reserveCount).toBe(1);
    expect(conn.getAutoCommit()).toBe(true);
    await conn.close();
    expect(reserved.released).toBe(true);
  });

  it("parses metadata from server_version_num", async () => {
    const { conn, reserved } = await harness();
    const meta = await conn.metadata();
    expect(meta).toEqual({ databaseProductName: "PostgreSQL", databaseMajorVersion: 18 });
    expect(reserved.statements()[0]).toContain("server_version_num");
  });

  it("forwards query() text and params and returns rows", async () => {
    const { conn, reserved } = await harness();
    reserved.rows = [{ id: 1, name: "x" }];
    const rows = await conn.query<{ id: number }>("SELECT $1::int AS id", [7]);
    expect(rows).toEqual([{ id: 1, name: "x" }]);
    expect(reserved.calls[0]).toEqual({ sql: "SELECT $1::int AS id", params: [7] });
  });

  it("tracks autoCommit across BEGIN/COMMIT/END/START TRANSACTION/ABORT", async () => {
    const { conn } = await harness();

    await conn.execute("BEGIN");
    expect(conn.getAutoCommit()).toBe(false);
    await conn.execute("COMMIT");
    expect(conn.getAutoCommit()).toBe(true);

    await conn.execute("START TRANSACTION");
    expect(conn.getAutoCommit()).toBe(false);
    await conn.execute("END");
    expect(conn.getAutoCommit()).toBe(true);

    await conn.execute("  begin  -- leading whitespace");
    expect(conn.getAutoCommit()).toBe(false);
    await conn.execute("ABORT");
    expect(conn.getAutoCommit()).toBe(true);
  });

  it("treats ROLLBACK TO SAVEPOINT as staying inside the transaction", async () => {
    const { conn, reserved } = await harness();

    await conn.execute("BEGIN");
    await conn.execute("SAVEPOINT sp1");
    expect(conn.getAutoCommit()).toBe(false);

    await conn.execute("ROLLBACK TO SAVEPOINT sp1");
    expect(conn.getAutoCommit()).toBe(false);
    await conn.execute("ROLLBACK TO sp1");
    expect(conn.getAutoCommit()).toBe(false);

    await conn.execute("ROLLBACK");
    expect(conn.getAutoCommit()).toBe(true);
    expect(reserved.statements()).not.toContain("COMMIT");
  });

  it("setAutoCommit emits BEGIN/COMMIT only on transitions", async () => {
    const { conn, reserved } = await harness();

    await conn.setAutoCommit(true);
    expect(reserved.statements()).toEqual([]);

    await conn.setAutoCommit(false);
    expect(conn.getAutoCommit()).toBe(false);
    await conn.setAutoCommit(false);
    expect(reserved.statements()).toEqual(["BEGIN"]);

    await conn.setAutoCommit(true);
    expect(conn.getAutoCommit()).toBe(true);
    expect(reserved.statements()).toEqual(["BEGIN", "COMMIT"]);
  });

  it("commit()/rollback() emit statements only inside a transaction", async () => {
    const { conn, reserved } = await harness();

    await conn.commit();
    await conn.rollback();
    expect(reserved.statements()).toEqual([]);

    await conn.execute("BEGIN");
    await conn.commit();
    expect(conn.getAutoCommit()).toBe(true);

    await conn.execute("BEGIN");
    await conn.rollback();
    expect(conn.getAutoCommit()).toBe(true);
    expect(reserved.statements()).toEqual(["BEGIN", "COMMIT", "BEGIN", "ROLLBACK"]);
  });

  it("close() issues a defensive ROLLBACK before releasing a mid-transaction session", async () => {
    const { conn, reserved } = await harness();
    await conn.execute("BEGIN");
    await conn.close();
    expect(reserved.statements()).toEqual(["BEGIN", "ROLLBACK"]);
    expect(reserved.released).toBe(true);
  });

  it("close() skips ROLLBACK in autoCommit and still releases", async () => {
    const { conn, reserved } = await harness();
    await conn.execute("SELECT 1");
    await conn.close();
    expect(reserved.statements()).toEqual(["SELECT 1"]);
    expect(reserved.released).toBe(true);
  });

  it("close() releases the session even when the defensive ROLLBACK fails", async () => {
    const { conn, reserved } = await harness();
    await conn.execute("BEGIN");
    reserved.failRollback = true;
    await expect(conn.close()).resolves.toBeUndefined();
    expect(reserved.released).toBe(true);
  });
});
