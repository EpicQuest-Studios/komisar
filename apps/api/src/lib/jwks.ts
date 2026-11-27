import {
  decryptPrivateJwk,
  encryptPrivateJwk,
  generateEs256Key,
  randomBytesBase64url,
  uuidv7,
  type JWK,
  type SigningKey,
} from "@komisar/crypto";
import {
  getActiveJwksKey,
  insertJwksKey,
  listPublicJwksKeyRows,
  pgAdvisoryXactLock,
  POSTGRES_ADVISORY_LOCKS,
  withTx,
  type Db,
  type JwksKeyRow,
} from "@komisar/db";

const PUBLIC_CACHE_TTL_MS = 15_000;
const SIGNING_CACHE_TTL_MS = 15_000;

const publicCache = new WeakMap<Db, { keys: JWK[]; at: number }>();
const signingCache = new WeakMap<Db, { key: SigningKey; at: number }>();

export function invalidateJwksCache(db?: Db): void {
  if (db) {
    publicCache.delete(db);
    signingCache.delete(db);
  }
}

function parseKeyRow(row: JwksKeyRow, kekSecret: string): SigningKey {
  return {
    kid: row.kid,
    privateJwk: decryptPrivateJwk(JSON.parse(row.private_jwk), kekSecret),
    publicJwk: JSON.parse(row.public_jwk) as JWK,
  };
}

/** Ensure the deployment has exactly one converged active ES256 signing key.
 *  On PostgreSQL the select/generate/insert critical section is serialized by
 *  a transaction-scoped advisory lock, so simultaneous pod boots cannot insert
 *  competing active keys. Private keys are envelope-encrypted at rest under a
 *  key derived from kekSecret. */
export async function ensureSigningKey(
  db: Db,
  kekSecret: string,
): Promise<SigningKey> {
  const outcome = await withTx(db, async (tx) => {
    await pgAdvisoryXactLock(tx, POSTGRES_ADVISORY_LOCKS.jwksBootstrap);
    const existing = await getActiveJwksKey(tx);
    if (existing) {
      return { key: parseKeyRow(existing, kekSecret), inserted: false };
    }

    const kid = `komisar-${randomBytesBase64url(8)}`;
    const generated = await generateEs256Key(kid);
    await insertJwksKey(tx, {
      id: uuidv7(),
      kid,
      privateJwk: JSON.stringify(encryptPrivateJwk(generated.privateJwk, kekSecret)),
      publicJwk: JSON.stringify(generated.publicJwk),
      status: "active",
    });
    return { key: generated, inserted: true };
  });

  if (outcome.inserted) invalidateJwksCache(db);
  signingCache.set(db, { key: outcome.key, at: Date.now() });
  return outcome.key;
}

export async function loadSigningKey(
  db: Db,
  kekSecret: string,
): Promise<SigningKey | null> {
  const cached = signingCache.get(db);
  if (cached && Date.now() - cached.at < SIGNING_CACHE_TTL_MS) return cached.key;
  const row = await getActiveJwksKey(db);
  if (!row) return null;
  const key = parseKeyRow(row, kekSecret);
  signingCache.set(db, { key, at: Date.now() });
  return key;
}

export async function loadPublicJwks(db: Db, forceRefresh = false): Promise<JWK[]> {
  const cached = publicCache.get(db);
  if (!forceRefresh && cached && Date.now() - cached.at < PUBLIC_CACHE_TTL_MS) {
    return cached.keys;
  }
  const rows = await listPublicJwksKeyRows(db);
  const keys = rows.map((row) => JSON.parse(row.public_jwk) as JWK);
  publicCache.set(db, { keys, at: Date.now() });
  return keys;
}
