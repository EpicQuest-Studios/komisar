import { createHash, webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import { sha256Bytes, solvePowChallenge } from "../src/pow.js";

function referenceSha256(data: string): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data, "utf8").digest());
}

function leadingZeroBits(hash: Uint8Array): number {
  let bits = 0;
  for (const byte of hash) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

describe("browser proof-of-work solver", () => {
  it("sha256Bytes matches the reference implementation on known vectors", () => {
    const vectors = ["", "abc", "challenge.12345", "a".repeat(200), "🇬🇧 unicode-ish input"];
    for (const input of vectors) {
      const bytes = new TextEncoder().encode(input);
      expect(Buffer.from(sha256Bytes(bytes)).toString("hex")).toBe(
        Buffer.from(referenceSha256(input)).toString("hex"),
      );
    }
    // RFC 4231-class sanity: sha256("") is the well-known empty digest.
    expect(Buffer.from(sha256Bytes(new Uint8Array())).toString("hex")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  it("solves challenges whose digests meet the required difficulty", async () => {
    const challenge = "test-challenge-abc";
    const difficulty = 8;
    const nonce = await solvePowChallenge(challenge, difficulty);
    expect(nonce).toMatch(/^\d+$/);
    const digest = referenceSha256(`${challenge}.${nonce}`);
    expect(leadingZeroBits(digest)).toBeGreaterThanOrEqual(difficulty);
  });

  it("reports progress while solving harder challenges", async () => {
    const attempts: number[] = [];
    const nonce = await solvePowChallenge("progress-challenge", 12, {
      onProgress: (info) => attempts.push(info.attempts),
    });
    expect(Number.parseInt(nonce, 10)).toBeGreaterThanOrEqual(0);
    if (Number.parseInt(nonce, 10) >= 1024) {
      expect(attempts.length).toBeGreaterThan(0);
      expect(attempts[0]).toBe(1024);
    }
  });

  it("aborts promptly when the signal fires", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(solvePowChallenge("x", 28, { signal: controller.signal })).rejects.toThrow(
      /aborted/,
    );
  });

  it("produces solutions the server-side verifier accepts byte-for-byte", async () => {
    // Cross-check the canonical contract: SHA-256 of "<challenge>.<nonce>" as UTF-8.
    const challenge = "cross-check-challenge";
    const nonce = await solvePowChallenge(challenge, 10);
    const subtleDigest = new Uint8Array(
      await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(`${challenge}.${nonce}`)),
    );
    expect(leadingZeroBits(subtleDigest)).toBeGreaterThanOrEqual(10);
    expect(Buffer.from(sha256Bytes(new TextEncoder().encode(`${challenge}.${nonce}`)))).toEqual(
      Buffer.from(subtleDigest),
    );
  });
});
