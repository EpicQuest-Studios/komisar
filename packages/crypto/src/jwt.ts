import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
} from "node:crypto";
import {
  generateKeyPair,
  exportJWK,
  SignJWT,
  importJWK,
  type JWK,
  type JSONWebKeySet,
} from "jose";

export type { JWK, JSONWebKeySet };

export interface SigningKey {
  kid: string;
  privateJwk: JWK;
  publicJwk: JWK;
}

export interface EncryptedJwkEnvelope {
  _enc: "aes-256-gcm";
  iv: string;
  tag: string;
  ct: string;
}

function deriveKek(secret: string): Buffer {
  return createHash("sha256")
    .update("komisar-jwks-kek-v1:")
    .update(secret)
    .digest();
}

/**
 * Envelope-encrypt a private JWK with AES-256-GCM when a KEK secret is provided.
 * If no KEK is provided, returns the plain JWK object.
 */
export function encryptPrivateJwk(
  jwk: JWK,
  kekSecret?: string | undefined,
): JWK | EncryptedJwkEnvelope {
  if (!kekSecret) return jwk;
  const key = deriveKek(kekSecret);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(jwk), "utf8");
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    _enc: "aes-256-gcm",
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ct: ct.toString("base64url"),
  };
}

/**
 * Decrypt a private JWK stored in `jwks_keys.private_jwk` (supports both
 * AES-256-GCM envelopes and legacy plaintext JWK objects transparently).
 */
export function decryptPrivateJwk(
  stored: unknown,
  kekSecret?: string | undefined,
): JWK {
  if (
    stored &&
    typeof stored === "object" &&
    "_enc" in stored &&
    (stored as { _enc?: unknown })._enc === "aes-256-gcm"
  ) {
    if (!kekSecret) {
      throw new Error("JWKS private key is encrypted at rest but no KEK secret is configured");
    }
    const env = stored as EncryptedJwkEnvelope;
    const key = deriveKek(kekSecret);
    const decipher = createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(env.iv, "base64url"),
    );
    decipher.setAuthTag(Buffer.from(env.tag, "base64url"));
    const pt = Buffer.concat([
      decipher.update(Buffer.from(env.ct, "base64url")),
      decipher.final(),
    ]);
    return JSON.parse(pt.toString("utf8")) as JWK;
  }
  return stored as JWK;
}

export async function generateEs256Key(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", {
    extractable: true,
  });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  privateJwk.kid = kid;
  privateJwk.alg = "ES256";
  publicJwk.kid = kid;
  publicJwk.alg = "ES256";
  publicJwk.use = "sig";
  return { kid, privateJwk, publicJwk };
}

export interface AssertionClaims {
  iss: string;
  aud: string;
  sub: string;
  jti: string;
  nonce?: string | undefined;
  acr: string;
  amr?: string[] | undefined;
  authTime?: number | undefined;
  ctxHash?: string | undefined;
  actor?: string | undefined;
  preferredUsername?: string | undefined;
  email?: string | undefined;
  emailVerified?: boolean | undefined;
  roles?: string[] | undefined;
  groups?: string[] | undefined;
  authRequestId: string;
  expiresInSeconds?: number;
}

export async function signAssertion(
  key: SigningKey,
  claims: AssertionClaims,
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const jwt = new SignJWT({
    acr: claims.acr,
    amr: claims.amr ?? ["pop", "uv"],
    auth_time: claims.authTime ?? nowSec,
    rid: claims.authRequestId,
    ...(claims.nonce ? { nonce: claims.nonce } : {}),
    ...(claims.ctxHash ? { ctx_hash: claims.ctxHash } : {}),
    ...(claims.actor ? { act: { sub: claims.actor } } : {}),
    ...(claims.preferredUsername ? { preferred_username: claims.preferredUsername } : {}),
    ...(claims.email ? { email: claims.email } : {}),
    ...(claims.email && claims.emailVerified !== undefined
      ? { email_verified: claims.emailVerified }
      : {}),
    ...(claims.roles?.length ? { roles: claims.roles } : {}),
    ...(claims.groups?.length ? { groups: claims.groups } : {}),
  })
    .setProtectedHeader({ alg: "ES256", kid: key.kid, typ: "JWT" })
    .setIssuer(claims.iss)
    .setAudience(claims.aud)
    .setSubject(claims.sub)
    .setJti(claims.jti)
    .setIssuedAt(nowSec)
    .setExpirationTime(`${claims.expiresInSeconds ?? 120}s`);
  const privateKey = await importJWK(key.privateJwk, "ES256");
  return jwt.sign(privateKey);
}
