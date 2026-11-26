import { describe, expect, it } from "vitest";
import { uuidv7 } from "../src/index.js";

describe("uuidv7", () => {
  it("generates RFC 9562 v7 UUIDs with time-ordered prefixes", () => {
    const first = uuidv7();
    const second = uuidv7();
    expect(first).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(second).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(first.slice(0, 13) <= second.slice(0, 13)).toBe(true);
    expect(first).not.toBe(second);
  });
});
