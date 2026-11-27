import {
  argon2 as argon2Callback,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";

const ARGON2_MEMORY = 19_456;
const ARGON2_PASSES = 2;
const ARGON2_PARALLELISM = 1;
const ARGON2_TAG_LENGTH = 32;
const ARGON2_VERSION = 19;
const ARGON2_MAX_MEMORY = 1_048_576;
const ARGON2_MAX_PASSES = 64;
const ARGON2_MAX_PARALLELISM = 64;
const SALT_BYTES = 16;
const MAX_PASSWORD_LENGTH = 128;
const DUMMY_SALT_B64URL = "AAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH_B64URL = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DUMMY_HASH = `$argon2id$v=${ARGON2_VERSION}$m=${ARGON2_MEMORY},t=${ARGON2_PASSES},p=${ARGON2_PARALLELISM}$${DUMMY_SALT_B64URL}$${DUMMY_HASH_B64URL}`;

interface ScryptParams {
  n: number;
  r: number;
  p: number;
}

interface Argon2Params {
  memory: number;
  passes: number;
  parallelism: number;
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

function deriveArgon2id(
  password: string,
  salt: Buffer,
  tagLength: number,
  params: Argon2Params,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    argon2Callback(
      "argon2id",
      {
        message: password,
        nonce: salt,
        parallelism: params.parallelism,
        tagLength,
        memory: params.memory,
        passes: params.passes,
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

function parsePhcArgon2id(storedHash: string): {
  params: Argon2Params;
  salt: Buffer;
  hash: Buffer;
} | null {
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "" || parts[1] !== "argon2id") return null;
  if (parts[2] !== `v=${ARGON2_VERSION}`) return null;
  const params = new Map<string, string>();
  for (const item of parts[3]!.split(",")) {
    const [key, value] = item.split("=", 2);
    if (!key || value === undefined) return null;
    params.set(key, value);
  }
  if (params.size !== 3) return null;
  const memory = Number(params.get("m"));
  const passes = Number(params.get("t"));
  const parallelism = Number(params.get("p"));
  if (
    !Number.isSafeInteger(memory) ||
    !Number.isSafeInteger(passes) ||
    !Number.isSafeInteger(parallelism)
  ) {
    return null;
  }
  if (parallelism < 1 || parallelism > ARGON2_MAX_PARALLELISM) return null;
  if (passes < 1 || passes > ARGON2_MAX_PASSES) return null;
  if (memory < 8 * parallelism || memory > ARGON2_MAX_MEMORY) return null;

  const salt = Buffer.from(parts[4] ?? "", "base64url");
  const hash = Buffer.from(parts[5] ?? "", "base64url");
  if (salt.length < 8 || hash.length < 4) return null;
  if (salt.toString("base64url") !== parts[4] || hash.toString("base64url") !== parts[5]) {
    return null;
  }
  return { params: { memory, passes, parallelism }, salt, hash };
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const derived = await deriveArgon2id(password, salt, ARGON2_TAG_LENGTH, {
    memory: ARGON2_MEMORY,
    passes: ARGON2_PASSES,
    parallelism: ARGON2_PARALLELISM,
  });
  return `$argon2id$v=${ARGON2_VERSION}$m=${ARGON2_MEMORY},t=${ARGON2_PASSES},p=${ARGON2_PARALLELISM}$${salt.toString("base64url")}$${derived.toString("base64url")}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  try {
    if (storedHash.startsWith("$argon2id$")) {
      const parsed = parsePhcArgon2id(storedHash);
      if (!parsed) return false;
      const derived = await deriveArgon2id(
        password,
        parsed.salt,
        parsed.hash.length,
        parsed.params,
      );
      return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
    }
    const parsed = parsePhcScrypt(storedHash);
    if (!parsed) return false;
    const derived = await deriveScrypt(
      password,
      parsed.salt,
      parsed.hash.length,
      parsed.params,
    );
    return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
  } catch {
    return false;
  }
}

export function needsPasswordRehash(storedHash: string): boolean {
  const parsed = parsePhcArgon2id(storedHash);
  if (!parsed) return true;
  return (
    parsed.params.memory < ARGON2_MEMORY ||
    parsed.params.passes < ARGON2_PASSES ||
    parsed.params.parallelism < ARGON2_PARALLELISM
  );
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
