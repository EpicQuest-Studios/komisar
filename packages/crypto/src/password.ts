import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";

const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SALT_BYTES = 16;
const MAX_PASSWORD_LENGTH = 128;
const DUMMY_SALT_B64URL = "AAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH_B64URL = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH = `$scrypt$n=${SCRYPT_N},r=${SCRYPT_R},p=${SCRYPT_P}$${DUMMY_SALT_B64URL}$${DUMMY_HASH_B64URL}`;

interface ScryptParams {
  n: number;
  r: number;
  p: number;
}

function deriveScrypt(
  password: string,
  salt: Buffer,
  keylen: number,
  params: ScryptParams,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(
      password,
      salt,
      keylen,
      {
        N: params.n,
        r: params.r,
        p: params.p,
        maxmem: 128 * 1024 * 1024,
      },
      (error, derivedKey) => {
        if (error) reject(error);
        else resolve(derivedKey);
      },
    );
  });
}

function parsePhcScrypt(storedHash: string): {
  params: ScryptParams;
  salt: Buffer;
  hash: Buffer;
} | null {
  const parts = storedHash.split("$");
  if (parts.length !== 5 || parts[0] !== "" || parts[1] !== "scrypt") return null;
  const params = new Map<string, string>();
  for (const item of parts[2]!.split(",")) {
    const [key, value] = item.split("=", 2);
    if (!key || value === undefined) return null;
    params.set(key, value);
  }
  const n = Number(params.get("n"));
  const r = Number(params.get("r"));
  const p = Number(params.get("p"));
  if (!Number.isSafeInteger(n) || !Number.isSafeInteger(r) || !Number.isSafeInteger(p)) return null;
  if (n < 2 || (n & (n - 1)) !== 0 || r < 1 || p < 1) return null;

  const salt = Buffer.from(parts[3] ?? "", "base64url");
  const hash = Buffer.from(parts[4] ?? "", "base64url");
  if (salt.length === 0 || hash.length === 0) return null;
  if (salt.toString("base64url") !== parts[3] || hash.toString("base64url") !== parts[4]) {
    return null;
  }
  return { params: { n, r, p }, salt, hash };
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const derived = await deriveScrypt(password, salt, SCRYPT_KEYLEN, {
    n: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `$scrypt$n=${SCRYPT_N},r=${SCRYPT_R},p=${SCRYPT_P}$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parsed = parsePhcScrypt(storedHash);
  if (!parsed) return false;
  const derived = await deriveScrypt(
    password,
    parsed.salt,
    parsed.hash.length,
    parsed.params,
  );
  return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
}

export async function verifyDummyPassword(password: string): Promise<void> {
  await verifyPassword(password, DUMMY_HASH);
}

export function validatePasswordStrength(password: string, minLength: number): boolean {
  return password.length >= minLength && password.length <= MAX_PASSWORD_LENGTH;
}

export function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}
