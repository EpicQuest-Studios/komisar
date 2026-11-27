import { describe, expect, it } from "vitest";
import { argon2Sync, randomBytes, scryptSync } from "node:crypto";
import {
  hashPassword,
  needsPasswordRehash,
  normalizeEmail,
  normalizeUsername,
  validatePasswordStrength,
  verifyDummyPassword,
  verifyPassword,
} from "../src/index.js";

function legacyScryptPhc(password: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(password, salt, 64, {
    N: 16_384,
    r: 8,
    p: 1,
    maxmem: 128 * 1024 * 1024,
  });
  return `$scrypt$n=16384,r=8,p=1$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

function argon2idPhc(password: string, params: { m: number; t: number; p: number }): string {
  const salt = randomBytes(16);
  const derived = argon2Sync("argon2id", {
    message: password,
    nonce: salt,
    parallelism: params.p,
    tagLength: 32,
    memory: params.m,
    passes: params.t,
  });
  return `$argon2id$v=19$m=${params.m},t=${params.t},p=${params.p}$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

describe("password hashing primitives", () => {
  it("hashes and verifies argon2id PHC strings", async () => {
    const password = "correct horse battery staple";
    const hash = await hashPassword(password);
    expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/);
    expect(hash).not.toContain(password);
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
    expect(await hashPassword(password)).not.toBe(hash);
  });

  it("verifies legacy scrypt PHC strings", async () => {
    const password = "correct horse battery staple";
    const hash = legacyScryptPhc(password);
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
  });

  it("verifies argon2id hashes with non-default stored parameters", async () => {
    const password = "correct horse battery staple";
    const hash = argon2idPhc(password, { m: 1024, t: 1, p: 1 });
    expect(await verifyPassword(password, hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
  });

  it("rejects malformed and wrong-parameter hashes without throwing", async () => {
    expect(await verifyPassword("password", "not-a-phc")).toBe(false);
    expect(await verifyPassword("password", "$scrypt$n=1023,r=8,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$pbkdf2$n=16384,r=8,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2id$v=16$m=19456,t=2,p=1$AAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2id$v=19$m=7,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAA")).toBe(false);
    expect(await verifyPassword("password", "$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAA")).toBe(false);
  });

  it("flags stored hashes that need a rehash on successful login", async () => {
    const password = "correct horse battery staple";
    expect(needsPasswordRehash(await hashPassword(password))).toBe(false);
    expect(needsPasswordRehash(legacyScryptPhc(password))).toBe(true);
    expect(needsPasswordRehash(argon2idPhc(password, { m: 9728, t: 2, p: 1 }))).toBe(true);
    expect(needsPasswordRehash(argon2idPhc(password, { m: 19456, t: 1, p: 1 }))).toBe(true);
    expect(needsPasswordRehash(argon2idPhc(password, { m: 65536, t: 3, p: 4 }))).toBe(false);
    expect(needsPasswordRehash("not-a-phc")).toBe(true);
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
