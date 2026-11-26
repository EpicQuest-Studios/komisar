import { describe, expect, it } from "vitest";
import {
  hashPassword,
  normalizeEmail,
  normalizeUsername,
  validatePasswordStrength,
  verifyDummyPassword,
  verifyPassword,
} from "../src/index.js";

describe("password hashing primitives", () => {
  it("hashes and verifies scrypt PHC strings", async () => {
    const password = "correct horse battery staple";
    const hash = await hashPassword(password);
    expect(hash).toMatch(/^\$scrypt\$n=16384,r=8,p=1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{86}$/);
    expect(hash).not.toContain(password);
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
    expect(await hashPassword(password)).not.toBe(hash);
  });

  it("rejects malformed and wrong-parameter hashes without throwing", async () => {
    expect(await verifyPassword("password", "not-a-phc")).toBe(false);
    expect(await verifyPassword("password", "$scrypt$n=1023,r=8,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$pbkdf2$n=16384,r=8,p=1$AAAA$AAAA")).toBe(false);
  });

  it("runs dummy verification for enumeration-resistant login failures", async () => {
    await expect(verifyDummyPassword("any password")).resolves.toBeUndefined();
  });

  it("validates length policy and normalizes identifiers", () => {
    expect(validatePasswordStrength("12345678", 8)).toBe(true);
    expect(validatePasswordStrength("1234567", 8)).toBe(false);
    expect(validatePasswordStrength("x".repeat(128), 8)).toBe(true);
    expect(validatePasswordStrength("x".repeat(129), 8)).toBe(false);
    expect(normalizeUsername("  Alice_01 ")).toBe("alice_01");
    expect(normalizeEmail("  PERSON@EXAMPLE.COM ")).toBe("person@example.com");
  });
});
