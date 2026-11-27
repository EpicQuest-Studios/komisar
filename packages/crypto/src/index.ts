import {
  createHmac,
  createHash,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

export function randomBytesBase64url(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** Generate an RFC 9562 UUIDv7 (48-bit Unix ms timestamp + 74 random bits). */
export function uuidv7(): string {
  const bytes = randomBytes(16);
  const ts = BigInt(Date.now());
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = (bytes[6]! & 0x0f) | 0x70;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Decode a user ID (UUIDv7 or legacy base64url handle) into raw bytes. */
export function userIdBytes(userId: string): Buffer {
  return UUID_RE.test(userId)
    ? Buffer.from(userId.replace(/-/g, ""), "hex")
    : Buffer.from(userId, "base64url");
}

export function sha256(input: string | Buffer): Buffer {
  return createHash("sha256").update(input).digest();
}

export function hmacSha256(
  key: string | Buffer,
  ...parts: (string | Buffer)[]
): Buffer {
  const h = createHmac("sha256", key);
  for (const p of parts) h.update(p);
  return h.digest();
}

/** Pairwise subject: deterministic per (client_id, user), unlinkable across apps. */
export function derivePairwiseSub(
  pepper: string | Buffer,
  clientId: string,
  userId: Buffer,
): string {
  return hmacSha256(pepper, "v1", clientId, userId).toString("base64url");
}

export function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Mint a 96-bit single-use recovery code (`pkr-XXXXXXXX-XXXXXXXX`). */
export function newRecoveryCode(): string {
  return `pkr-${randomBytesBase64url(6)}-${randomBytesBase64url(6)}`;
}

export function sha256Base64url(input: string | Buffer): string {
  return sha256(input).toString("base64url");
}

/** PKCE S256 check: base64url(sha256(verifier)) === challenge. */
export function pkceVerify(verifier: string, challenge: string): boolean {
  return safeEqual(
    Buffer.from(sha256Base64url(verifier)),
    Buffer.from(challenge),
  );
}

export {
  hashPassword,
  needsPasswordRehash,
  verifyPassword,
  verifyDummyPassword,
  validatePasswordStrength,
  normalizeUsername,
  normalizeEmail,
} from "./password.js";
export {
  generateEs256Key,
  signAssertion,
  encryptPrivateJwk,
  decryptPrivateJwk,
} from "./jwt.js";
export type {
  SigningKey,
  AssertionClaims,
  JWK,
  EncryptedJwkEnvelope,
} from "./jwt.js";
