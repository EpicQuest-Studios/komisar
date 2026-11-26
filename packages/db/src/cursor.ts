export type KeysetSortOrder = "asc" | "desc";

export interface KeysetCursor {
  sort: string;
  order: KeysetSortOrder;
  value: string | number | null;
  id: string;
}

/** Typed error thrown whenever an opaque keyset cursor cannot be trusted. */
export class InvalidCursorError extends Error {
  readonly code = "invalid_cursor";

  constructor(message = "malformed keyset cursor") {
    super(message);
    this.name = "InvalidCursorError";
  }
}

const CURSOR_VERSION = 1;
const MAX_CURSOR_LENGTH = 4096;
const MAX_SORT_LENGTH = 64;
const MAX_ID_LENGTH = 256;
const MAX_STRING_VALUE_LENGTH = 512;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function validSortOrder(value: unknown): value is KeysetSortOrder {
  return value === "asc" || value === "desc";
}

function validCursorValue(value: unknown): value is string | number | null {
  if (value === null) return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value === "string") return value.length <= MAX_STRING_VALUE_LENGTH;
  return false;
}

function assertCursorShape(input: unknown): asserts input is KeysetCursor {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new InvalidCursorError();
  }
  const cursor = input as Record<string, unknown>;
  if (
    typeof cursor.sort !== "string" ||
    cursor.sort.length === 0 ||
    cursor.sort.length > MAX_SORT_LENGTH ||
    !validSortOrder(cursor.order) ||
    !validCursorValue(cursor.value) ||
    typeof cursor.id !== "string" ||
    cursor.id.length === 0 ||
    cursor.id.length > MAX_ID_LENGTH
  ) {
    throw new InvalidCursorError();
  }
}

/** Encode the last row's keyset position as an opaque base64url cursor. */
export function encodeCursor(cursor: KeysetCursor): string {
  assertCursorShape(cursor);
  return Buffer.from(JSON.stringify({
    v: CURSOR_VERSION,
    s: cursor.sort,
    o: cursor.order,
    k: cursor.value,
    id: cursor.id,
  }), "utf8").toString("base64url");
}

/**
 * Decode and validate an opaque keyset cursor. When expected sort/order are
 * supplied, a cursor minted for a different ordering is treated as malformed.
 */
export function decodeCursor(
  encoded: string,
  expected: { sort?: string | undefined; order?: KeysetSortOrder | undefined } = {},
): KeysetCursor {
  if (
    typeof encoded !== "string" ||
    encoded.length === 0 ||
    encoded.length > MAX_CURSOR_LENGTH ||
    !BASE64URL_RE.test(encoded)
  ) {
    throw new InvalidCursorError();
  }

  let text: string;
  try {
    const bytes = Buffer.from(encoded, "base64url");
    if (bytes.length === 0 || bytes.toString("base64url") !== encoded) {
      throw new InvalidCursorError();
    }
    text = bytes.toString("utf8");
  } catch (error) {
    if (error instanceof InvalidCursorError) throw error;
    throw new InvalidCursorError();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new InvalidCursorError();
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new InvalidCursorError();
  }
  const payload = parsed as Record<string, unknown>;
  const cursor = {
    sort: payload.s,
    order: payload.o,
    value: payload.k,
    id: payload.id,
  };
  if (payload.v !== CURSOR_VERSION) throw new InvalidCursorError();
  assertCursorShape(cursor);
  if (
    (expected.sort !== undefined && cursor.sort !== expected.sort) ||
    (expected.order !== undefined && cursor.order !== expected.order)
  ) {
    throw new InvalidCursorError("keyset cursor does not match the requested sort order");
  }
  return cursor;
}
