import type { DatabaseSync } from "node:sqlite";
import type {
  SqlConnection,
  SqlDataSource,
} from "@epicquest-studios/schema-reconciler-core";
import { SqliteConnection } from "@epicquest-studios/schema-reconciler-sqlite";

/**
 * node:sqlite DatabaseSync → the reconciler's SqlDataSource SPI over a
 * connection the caller owns. The engine ATTACHes its scratch namespace on
 * this same session and calls close() when the run ends, so the wrapper
 * returned here must release reconcile state — an uncommitted transaction
 * and any deferred scratch DETACHes — without closing the shared
 * DatabaseSync, which the owning Db keeps open for its lifetime (in-memory
 * databases in particular vanish with their only connection).
 */
export class NonClosingSqliteDataSource implements SqlDataSource {
  constructor(private readonly database: DatabaseSync) {}

  async connect(): Promise<SqlConnection> {
    return new NonClosingSqliteConnection(this.database);
  }
}

class NonClosingSqliteConnection extends SqliteConnection {
  /**
   * SqliteConnection.close() ends with database.close(); here that handle is
   * shared, so rollback() is the whole job — it releases any open
   * transaction and runs the deferred scratch DETACH flush.
   */
  override async close(): Promise<void> {
    if (!this.database.isOpen) return;
    await this.rollback();
  }
}
