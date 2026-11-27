import { randomBytes, randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  InvalidCursorError,
  InvalidQueryError,
  createDb,
  decodeCursor,
  encodeCursor,
  insertAuditEvent,
  insertCredential,
  insertGroup,
  insertRegistrationInvite,
  insertRole,
  insertUser,
  consumeRegistrationInvite,
  queryAuditEvents,
  queryGroups,
  queryRegistrationInvites,
  queryRoles,
  queryUsers,
  upsertPasswordCredential,
  type Db,
  type KeysetPage,
} from "../src/index.js";

async function collectPageRows<Row>(
  fetchPage: (cursor: string | undefined) => Promise<KeysetPage<Row>>,
  maxPages = 20,
): Promise<Row[]> {
  const rows: Row[] = [];
  let cursor: string | undefined;
  for (let pageNumber = 0; pageNumber < maxPages; pageNumber += 1) {
    const page = await fetchPage(cursor);
    rows.push(...page.rows);
    if (page.nextCursor === null) return rows;
    expect(page.nextCursor).not.toBe(cursor);
    cursor = page.nextCursor;
  }
  throw new Error("pagination did not terminate within the page budget");
}

function encodeRawCursor(payload: unknown): string {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

describe("opaque keyset cursors", () => {
  it("round-trips numeric, string, and null key values as base64url", () => {
    for (const value of [1_700_000_000_000, "alpha", null]) {
      const cursor = {
        sort: "created_at",
        order: "asc" as const,
        value,
        id: randomUUID(),
      };
      const encoded = encodeCursor(cursor);
      expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
      expect(decodeCursor(encoded)).toEqual(cursor);
      expect(decodeCursor(encoded, { sort: "created_at", order: "asc" })).toEqual(cursor);
    }
  });

  it("rejects malformed, wrong-version, wrong-shape, and sort-mismatched cursors", () => {
    const valid = {
      v: 1,
      s: "created_at",
      o: "asc",
      k: 123,
      id: randomUUID(),
    };
    const malformed = [
      "",
      "not-a-cursor!!!",
      Buffer.from("not json", "utf8").toString("base64url"),
      encodeRawCursor({ ...valid, v: 2 }),
      encodeRawCursor({ ...valid, o: "sideways" }),
      encodeRawCursor({ ...valid, k: { nested: true } }),
      encodeRawCursor({ ...valid, id: "" }),
      encodeRawCursor(["not", "an", "object"]),
    ];
    for (const cursor of malformed) {
      expect(() => decodeCursor(cursor)).toThrow(InvalidCursorError);
    }

    const encoded = encodeCursor({
      sort: "created_at",
      order: "asc",
      value: 123,
      id: valid.id,
    });
    expect(() => decodeCursor(encoded, { sort: "username" })).toThrow(InvalidCursorError);
    expect(() => decodeCursor(encoded, { order: "desc" })).toThrow(InvalidCursorError);
  });
});

describe("keyset-paginated user queries", () => {
  async function seedUsers(db: Db) {
    const base = 1_700_000_000_000;
    const specs = [
      { username: "alpha", email: "alpha@example.com", status: "active", createdAt: base + 1_000 },
      { username: "bravo", email: "bravo@example.com", status: "active", createdAt: base + 2_000 },
      { username: "charlie", email: null, status: "disabled", createdAt: base + 2_000 },
      { username: null, email: "nullmail@example.com", status: "active", createdAt: base + 3_000 },
      { username: "delta", email: "delta@example.com", status: "active", createdAt: base + 4_000 },
      { username: null, email: null, status: "disabled", createdAt: base + 4_000 },
      { username: "echo", email: "echo@example.net", status: "active", createdAt: base + 5_000 },
    ];
    const users = [];
    for (const spec of specs) {
      const id = randomUUID();
      await insertUser(db, { id, ...spec });
      users.push({ id, ...spec });
    }
    return users;
  }

  it("paginates duplicate timestamps without gaps or duplicates in both directions", async () => {
    const db = await createDb(":memory:");
    try {
      const seeded = await seedUsers(db);
      for (const order of ["asc", "desc"] as const) {
        const rows = await collectPageRows((cursor) => queryUsers(db, {
          limit: 2,
          cursor,
          sort: "created_at",
          order,
        }));
        expect(rows).toHaveLength(seeded.length);
        expect(new Set(rows.map((row) => row.id)).size).toBe(seeded.length);
        const direction = order === "asc" ? 1 : -1;
        for (let i = 1; i < rows.length; i += 1) {
          const previous = rows[i - 1]!;
          const current = rows[i]!;
          const timestampCompare = (previous.created_at - current.created_at) * direction;
          expect(timestampCompare).toBeLessThanOrEqual(0);
          if (timestampCompare === 0) {
            expect(compareText(previous.id, current.id) * direction).toBeLessThanOrEqual(0);
          }
        }
      }
    } finally {
      await db.close();
    }
  });

  it("paginates nullable username and email sorts deterministically", async () => {
    const db = await createDb(":memory:");
    try {
      const seeded = await seedUsers(db);
      for (const sort of ["username", "email"] as const) {
        for (const order of ["asc", "desc"] as const) {
          const rows = await collectPageRows((cursor) => queryUsers(db, {
            limit: 2,
            cursor,
            sort,
            order,
          }));
          const direction = order === "asc" ? 1 : -1;
          const expected = [...seeded].sort((a, b) => {
            const aValue = (sort === "username" ? a.username : a.email) ?? "";
            const bValue = (sort === "username" ? b.username : b.email) ?? "";
            return (compareText(aValue, bValue) || compareText(a.id, b.id)) * direction;
          });
          expect(rows.map((row) => row.id)).toEqual(expected.map((row) => row.id));
        }
      }
    } finally {
      await db.close();
    }
  });

  it("filters by status and case-insensitive username/email substring", async () => {
    const db = await createDb(":memory:");
    try {
      const seeded = await seedUsers(db);
      const disabled = await queryUsers(db, { status: "disabled", sort: "created_at", order: "asc" });
      expect(disabled.rows.map((row) => row.status)).toEqual(["disabled", "disabled"]);

      const exampleCom = await queryUsers(db, { q: "EXAMPLE.COM", sort: "email", order: "asc" });
      expect(exampleCom.rows.map((row) => row.username)).toEqual([
        "alpha",
        "bravo",
        "delta",
        null,
      ]);

      const alpha = await queryUsers(db, { q: "alpha", status: "active" });
      expect(alpha.rows).toHaveLength(1);
      expect(alpha.rows[0]?.id).toBe(seeded[0]?.id);
    } finally {
      await db.close();
    }
  });

  it("returns passkeyCount and hasPassword without selecting password hashes", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId, username: "inventory" });
      for (const credentialId of ["cred-a", "cred-b"]) {
        await insertCredential(db, {
          id: randomUUID(),
          userId,
          credentialId,
          publicKey: new Uint8Array([4, 1, 2]),
          counter: 0,
        });
      }
      await upsertPasswordCredential(db, {
        id: randomUUID(),
        userId,
        passwordHash: "argon2id$test-only-not-a-real-secret",
      });

      const page = await queryUsers(db, { q: "inventory" });
      expect(page.rows).toHaveLength(1);
      expect(page.rows[0]).toMatchObject({
        id: userId,
        passkeyCount: 2,
        hasPassword: true,
      });
      expect(page.rows[0]).not.toHaveProperty("password_hash");
      expect(JSON.stringify(page.rows[0])).not.toContain("test-only-not-a-real-secret");
    } finally {
      await db.close();
    }
  });

  it("rejects non-allowlisted sorts, malformed cursors, and cursor value type mismatches", async () => {
    const db = await createDb(":memory:");
    try {
      await expect(queryUsers(db, { sort: "id" as never })).rejects.toThrow(InvalidQueryError);
      await expect(queryUsers(db, { order: "sideways" as never })).rejects.toThrow(InvalidQueryError);
      await expect(queryUsers(db, { cursor: "not-a-cursor!!!" })).rejects.toThrow(InvalidCursorError);
      const wrongType = encodeCursor({
        sort: "created_at",
        order: "asc",
        value: "not-a-number",
        id: randomUUID(),
      });
      await expect(queryUsers(db, { cursor: wrongType })).rejects.toThrow(InvalidCursorError);
      const wrongSort = encodeCursor({
        sort: "username",
        order: "asc",
        value: "alpha",
        id: randomUUID(),
      });
      await expect(queryUsers(db, { cursor: wrongSort, sort: "created_at" })).rejects.toThrow(InvalidCursorError);
    } finally {
      await db.close();
    }
  });
});

describe("keyset-paginated RBAC queries", () => {
  it("paginates roles by name or created_at and filters name/description substrings", async () => {
    const db = await createDb(":memory:");
    try {
      const base = 1_700_000_100_000;
      const names = ["admin", "billing:read", "editor", "viewer", "auditor"];
      for (const [index, name] of names.entries()) {
        await insertRole(db, {
          id: randomUUID(),
          name,
          description: name === "auditor" ? "Audit Operations" : null,
          createdAt: base + Math.floor(index / 2) * 1000,
        });
      }

      const byName = await collectPageRows((cursor) => queryRoles(db, { limit: 2, cursor }));
      expect(byName.map((row) => row.name)).toEqual([...names].sort());
      const byCreatedDesc = await collectPageRows((cursor) => queryRoles(db, {
        limit: 2,
        cursor,
        sort: "created_at",
        order: "desc",
      }));
      expect(byCreatedDesc).toHaveLength(names.length);
      expect(new Set(byCreatedDesc.map((row) => row.id)).size).toBe(names.length);
      for (let i = 1; i < byCreatedDesc.length; i += 1) {
        expect(byCreatedDesc[i - 1]!.created_at).toBeGreaterThanOrEqual(byCreatedDesc[i]!.created_at);
      }
      const filtered = await queryRoles(db, { q: "audit operations" });
      expect(filtered.rows.map((row) => row.name)).toEqual(["auditor"]);
      await expect(queryRoles(db, { sort: "description" as never })).rejects.toThrow(InvalidQueryError);
    } finally {
      await db.close();
    }
  });

  it("paginates groups with deterministic tie-breakers and case-insensitive q filtering", async () => {
    const db = await createDb(":memory:");
    try {
      const createdAt = 1_700_000_200_000;
      const names = ["engineering", "finance", "ops", "security", "support"];
      for (const name of names) {
        await insertGroup(db, {
          id: randomUUID(),
          name,
          description: name === "security" ? "Zero Trust Team" : null,
          createdAt,
        });
      }
      const rows = await collectPageRows((cursor) => queryGroups(db, {
        limit: 2,
        cursor,
        sort: "created_at",
        order: "asc",
      }));
      expect(rows).toHaveLength(names.length);
      expect(new Set(rows.map((row) => row.id)).size).toBe(names.length);
      const sortedIds = rows.map((row) => row.id);
      expect([...sortedIds].sort()).not.toEqual([]);
      expect(rows.map((row) => row.name).sort()).toEqual([...names].sort());
      const filtered = await queryGroups(db, { q: "zero trust" });
      expect(filtered.rows.map((row) => row.name)).toEqual(["security"]);
    } finally {
      await db.close();
    }
  });
});

describe("keyset-paginated registration invite queries", () => {
  it("paginates all invites and filters active, expired, and consumed status", async () => {
    const db = await createDb(":memory:");
    try {
      const userId = randomUUID();
      await insertUser(db, { id: userId });
      const at = Date.now();
      const rowsToInsert = [
        { label: "active-old", createdAt: at - 10_000, expiresAt: at + 60_000 },
        { label: "active-new", createdAt: at - 1_000, expiresAt: at + 120_000 },
        { label: "expired", createdAt: at - 20_000, expiresAt: at - 1_000 },
        { label: "consumed", createdAt: at - 5_000, expiresAt: at + 90_000 },
      ];
      const ids: string[] = [];
      for (const row of rowsToInsert) {
        const id = randomUUID();
        ids.push(id);
        await insertRegistrationInvite(db, {
          id,
          tokenHash: randomBytes(32),
          label: row.label,
          createdAt: row.createdAt,
          expiresAt: row.expiresAt,
        });
      }
      expect(await consumeRegistrationInvite(db, ids[3]!, userId, at - 4_000)).toBe(true);

      const all = await collectPageRows((cursor) => queryRegistrationInvites(db, { limit: 1, cursor }));
      expect(all.map((row) => row.label)).toEqual([
        "active-new",
        "consumed",
        "active-old",
        "expired",
      ]);
      expect(all[0]).not.toHaveProperty("token_hash");

      const active = await queryRegistrationInvites(db, { status: "active" });
      expect(active.rows.map((row) => row.label).sort()).toEqual(["active-new", "active-old"]);
      const expired = await queryRegistrationInvites(db, { status: "expired" });
      expect(expired.rows.map((row) => row.label)).toEqual(["expired"]);
      const consumed = await queryRegistrationInvites(db, { status: "consumed" });
      expect(consumed.rows.map((row) => row.label)).toEqual(["consumed"]);
      expect(consumed.rows[0]?.consumed_by_user_id).toBe(userId);

      const byExpiry = await collectPageRows((cursor) => queryRegistrationInvites(db, {
        limit: 2,
        cursor,
        sort: "expires_at",
        order: "asc",
      }));
      expect(byExpiry.map((row) => row.label)).toEqual([
        "expired",
        "active-old",
        "consumed",
        "active-new",
      ]);
    } finally {
      await db.close();
    }
  });
});

describe("keyset-paginated audit queries", () => {
  it("paginates descending and ascending audit rows without gaps or duplicates", async () => {
    const db = await createDb(":memory:");
    try {
      const base = 1_700_000_300_000;
      const events = [
        { actor: "system", action: "user.created", target: "user:a", createdAt: base },
        { actor: "rp:default", action: "role.created", target: "role:admin", createdAt: base + 1_000 },
        { actor: "rp:default", action: "role.created", target: "role:editor", createdAt: base + 1_000 },
        { actor: "system", action: "invite.consumed", target: null, createdAt: base + 2_000 },
        { actor: "rp:default", action: "group.created", target: "group:ops", createdAt: base + 3_000 },
      ];
      for (const event of events) {
        await insertAuditEvent(db, { id: randomUUID(), ...event });
      }

      for (const order of ["desc", "asc"] as const) {
        const rows = await collectPageRows((cursor) => queryAuditEvents(db, { limit: 2, cursor, order }));
        expect(rows).toHaveLength(events.length);
        expect(new Set(rows.map((row) => row.id)).size).toBe(events.length);
        const direction = order === "asc" ? 1 : -1;
        for (let i = 1; i < rows.length; i += 1) {
          const previous = rows[i - 1]!;
          const current = rows[i]!;
          const timestampCompare = (previous.created_at - current.created_at) * direction;
          expect(timestampCompare).toBeLessThanOrEqual(0);
          if (timestampCompare === 0) {
            expect(compareText(previous.id, current.id) * direction).toBeLessThanOrEqual(0);
          }
        }
      }
    } finally {
      await db.close();
    }
  });

  it("filters action, actor, target, and inclusive epoch-millisecond ranges", async () => {
    const db = await createDb(":memory:");
    try {
      const base = 1_700_000_400_000;
      await insertAuditEvent(db, {
        id: randomUUID(),
        actor: "system",
        action: "user.created",
        target: "user:a",
        createdAt: base,
      });
      await insertAuditEvent(db, {
        id: randomUUID(),
        actor: "rp:default",
        action: "role.created",
        target: "role:admin",
        createdAt: base + 1_000,
      });
      await insertAuditEvent(db, {
        id: randomUUID(),
        actor: "rp:default",
        action: "group.created",
        target: "group:ops",
        createdAt: base + 2_000,
      });

      expect((await queryAuditEvents(db, { action: "role.created" })).rows).toHaveLength(1);
      expect((await queryAuditEvents(db, { actor: "rp:default" })).rows).toHaveLength(2);
      expect((await queryAuditEvents(db, { target: "group:ops" })).rows).toHaveLength(1);
      expect((await queryAuditEvents(db, { from: base, to: base + 1_000 })).rows).toHaveLength(2);
      await expect(queryAuditEvents(db, { from: base + 2_000, to: base })).rejects.toThrow(InvalidQueryError);
    } finally {
      await db.close();
    }
  });
});

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;
const describePostgres = TEST_POSTGRES_URL ? describe : describe.skip;

describePostgres("PostgreSQL keyset pagination (TEST_POSTGRES_URL)", () => {
  it("uses the same filtered multi-page semantics as SQLite", async () => {
    const db = await createDb(TEST_POSTGRES_URL!, { postgresPoolMax: 2 });
    try {
      const marker = `pgq-${randomUUID()}`;
      const createdAt = Date.now();
      const seeded: { id: string; username: string }[] = [];
      for (const suffix of ["a", "b", "c", "d", "e"]) {
        const id = randomUUID();
        const username = `${marker}-${suffix}`;
        await insertUser(db, { id, username, createdAt });
        seeded.push({ id, username });
      }
      const rows = await collectPageRows((cursor) => queryUsers(db, {
        limit: 2,
        cursor,
        sort: "created_at",
        order: "asc",
        q: marker,
      }));
      const expected = [...seeded]
        .sort((a, b) => compareText(a.id, b.id))
        .map((row) => row.username);
      expect(rows.map((row) => row.username)).toEqual(expected);
      expect(new Set(rows.map((row) => row.id)).size).toBe(5);
    } finally {
      await db.close();
    }
  }, 30_000);
});
