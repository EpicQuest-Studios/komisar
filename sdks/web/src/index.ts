const PENDING_KEY = "komisar.pending";

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64url(s: string): ArrayBuffer {
  const padded = s
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(s.length + ((4 - (s.length % 4)) % 4), "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return { verifier, challenge: b64url(new Uint8Array(digest)) };
}

import { solvePowChallenge, type PowSolveInfo } from "./pow.js";
export { sha256Bytes, solvePowChallenge } from "./pow.js";
export type { PowSolveInfo, SolvePowChallengeOptions } from "./pow.js";

export interface PendingLogin {
  codeVerifier: string;
  state: string;
  nonce: string;
}

function savePending(pending: PendingLogin): void {
  const payload = JSON.stringify(pending);
  try {
    sessionStorage.setItem(PENDING_KEY, payload);
    sessionStorage.setItem(`${PENDING_KEY}.${pending.state}`, payload);
  } catch {
    // sessionStorage may be restricted in sandboxed contexts; caller still receives codeVerifier in memory
  }
}

// Per-page in-memory memo so React 18+ StrictMode double-effect calls on /callback
// receive the same PendingLogin instead of null on the second read.
let lastConsumed: PendingLogin | null = null;

export function consumePending(expectedState?: string): PendingLogin | null {
  try {
    if (expectedState) {
      const stateKey = `${PENDING_KEY}.${expectedState}`;
      const byState = sessionStorage.getItem(stateKey);
      if (byState) {
        sessionStorage.removeItem(stateKey);
        if (sessionStorage.getItem(PENDING_KEY) === byState) {
          sessionStorage.removeItem(PENDING_KEY);
        }
        lastConsumed = JSON.parse(byState) as PendingLogin;
        return lastConsumed;
      }
    }
    const raw = sessionStorage.getItem(PENDING_KEY);
    if (raw) {
      sessionStorage.removeItem(PENDING_KEY);
      const parsed = JSON.parse(raw) as PendingLogin;
      if (parsed.state) {
        sessionStorage.removeItem(`${PENDING_KEY}.${parsed.state}`);
      }
      if (!expectedState || parsed.state === expectedState) {
        lastConsumed = parsed;
        return parsed;
      }
    }
    if (
      lastConsumed &&
      (!expectedState || lastConsumed.state === expectedState)
    ) {
      return lastConsumed;
    }
    return null;
  } catch {
    return lastConsumed;
  }
}

// ── WebAuthn JSON ↔ Browser Credential Helpers ─────────────────────────────

type PubKeyCredStatic = typeof PublicKeyCredential & {
  parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
};

function toCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const PK = typeof PublicKeyCredential !== "undefined" ? (PublicKeyCredential as PubKeyCredStatic) : undefined;
  if (PK && typeof PK.parseCreationOptionsFromJSON === "function") {
    try {
      return PK.parseCreationOptionsFromJSON(raw);
    } catch {
      // fall through to manual decode
    }
  }
  const user = raw.user as { id: string; name: string; displayName: string };
  const exclude = (raw.excludeCredentials as { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[] | undefined) ?? [];
  return {
    ...(raw as unknown as PublicKeyCredentialCreationOptions),
    challenge: unb64url(raw.challenge as string),
    user: {
      ...user,
      id: unb64url(user.id),
    },
    excludeCredentials: exclude.map((x) => ({
      ...x,
      id: unb64url(x.id),
    })),
  };
}

function toRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const PK = typeof PublicKeyCredential !== "undefined" ? (PublicKeyCredential as PubKeyCredStatic) : undefined;
  if (PK && typeof PK.parseRequestOptionsFromJSON === "function") {
    try {
      return PK.parseRequestOptionsFromJSON(raw);
    } catch {
      // fall through to manual decode
    }
  }
  const allow = (raw.allowCredentials as { id: string; type: "public-key"; transports?: AuthenticatorTransport[] }[] | undefined) ?? [];
  return {
    ...(raw as unknown as PublicKeyCredentialRequestOptions),
    challenge: unb64url(raw.challenge as string),
    allowCredentials: allow.map((x) => ({
      ...x,
      id: unb64url(x.id),
    })),
  };
}

function credentialToJSON(cred: Credential | null): Record<string, unknown> {
  if (!cred) throw new Error("No passkey credential was returned.");
  const pk = cred as PublicKeyCredential;
  if (typeof pk.toJSON === "function") {
    return pk.toJSON() as unknown as Record<string, unknown>;
  }
  const resp = pk.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const out: Record<string, unknown> = {
    id: pk.id,
    rawId: b64url(new Uint8Array(pk.rawId)),
    type: pk.type,
    authenticatorAttachment: pk.authenticatorAttachment ?? undefined,
    clientExtensionResults:
      typeof pk.getClientExtensionResults === "function"
        ? pk.getClientExtensionResults()
        : {},
  };
  if ("attestationObject" in resp && resp.attestationObject) {
    out.response = {
      clientDataJSON: b64url(new Uint8Array(resp.clientDataJSON)),
      attestationObject: b64url(new Uint8Array(resp.attestationObject)),
      ...(typeof resp.getTransports === "function"
        ? { transports: resp.getTransports() }
        : {}),
    };
  } else {
    out.response = {
      clientDataJSON: b64url(new Uint8Array(resp.clientDataJSON)),
      authenticatorData: b64url(new Uint8Array(resp.authenticatorData)),
      signature: b64url(new Uint8Array(resp.signature)),
      ...(resp.userHandle ? { userHandle: b64url(new Uint8Array(resp.userHandle)) } : {}),
    };
  }
  return out;
}

// ── Headless Programmatic Inline SDK (Login, Registration, Recovery) ───────

export class KomisarError extends Error {
  readonly code?: string | undefined;

  constructor(message: string, code?: string | undefined) {
    super(message);
    this.name = "KomisarError";
    this.code = code;
  }
}

function apiError(
  json: { error?: { message?: string | undefined; code?: string | undefined } | undefined },
  fallback: string,
): KomisarError {
  return new KomisarError(json.error?.message || fallback, json.error?.code);
}

interface PowErrorEnvelope {
  error?: {
    code?: string | undefined;
    pow?:
      | { challengeId?: string | undefined; challenge?: string | undefined; difficulty?: number | undefined }
      | undefined;
  } | undefined;
}

/**
 * POST an inline initiation payload, transparently solving and retrying once
 * when the server demands proof-of-work (pow_required/pow_invalid with an
 * embedded fresh challenge). Any second failure surfaces to the caller.
 */
async function postInlineWithPow(
  base: string,
  path: string,
  body: Record<string, unknown>,
  opts: InlineBaseOptions,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const url = `${base}${path}`;
  const send = (pow?: string) =>
    fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...extraHeaders },
      body: JSON.stringify(pow === undefined ? body : { ...body, pow }),
    });
  const res = await send();
  if (res.status !== 403) return res;
  const peek = (await res.clone().json().catch(() => ({}))) as PowErrorEnvelope;
  const challenge = peek.error?.pow;
  if (
    (peek.error?.code !== "pow_required" && peek.error?.code !== "pow_invalid") ||
    !challenge?.challengeId ||
    !challenge.challenge ||
    typeof challenge.difficulty !== "number"
  ) {
    return res;
  }
  const nonce = await solvePowChallenge(challenge.challenge, challenge.difficulty, {
    onProgress: opts.onPowProgress,
  });
  return send(`${challenge.challengeId}.${nonce}`);
}

export interface InlineBaseOptions {
  apiUrl: string;
  clientId: string;
  redirectUri?: string | undefined;
  actionContext?: string | undefined;
  actor?: string | undefined;
  deviceName?: string | undefined;
  /** Progress callback while solving a server-required proof-of-work challenge. */
  onPowProgress?: ((info: PowSolveInfo) => void) | undefined;
}

export interface InlineRegisterOptions extends InlineBaseOptions {
  inviteToken?: string | undefined;
}

export interface InlineAddCredentialOptions extends InlineBaseOptions {
  /** Recent ES256 id_token (skips the initial passkey assertion for password-authenticated users). */
  idToken?: string | undefined;
}

export interface InlineRecoverOptions extends InlineBaseOptions {
  recoveryCode: string;
  /** Revoke all other credentials on recovery (default true). */
  revokeExisting?: boolean | undefined;
}

export interface InlineAuthResult {
  code: string;
  codeVerifier: string;
  state: string;
  nonce: string;
  redirect: string;
  recoveryCodes?: string[] | undefined;
}

async function initPkceSession(): Promise<{
  verifier: string;
  challenge: string;
  state: string;
  nonce: string;
}> {
  const { verifier, challenge } = await pkce();
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  savePending({ codeVerifier: verifier, state, nonce });
  return { verifier, challenge, state, nonce };
}

/**
 * Perform a 100% inline passkey login on the client's website with zero redirects
 * to the authentication service. The passkey assertion runs directly against the client's own
 * domain (`rpId = location.hostname`).
 */
export async function signInInline(opts: InlineBaseOptions): Promise<InlineAuthResult> {
  const base = opts.apiUrl.replace(/\/$/, "");
  const redirectUri = opts.redirectUri || `${location.origin}/callback`;
  const { verifier, challenge, state, nonce } = await initPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/auth/options", {
    client_id: opts.clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.actor ? { actor: opts.actor } : {}),
  }, opts);
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Failed to initialize inline passkey sign-in");
  }

  const cred = await navigator.credentials.get({
    publicKey: toRequestOptions(optJson.options),
  });

  const verRes = await fetch(`${base}/v1/inline/auth/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: optJson.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as {
    ok?: boolean;
    code?: string;
    redirect?: string;
    error?: { message?: string; code?: string };
  };
  if (!verRes.ok || !verJson.ok || !verJson.code || !verJson.redirect) {
    throw apiError(verJson, "Inline passkey verification failed");
  }

  return {
    code: verJson.code,
    codeVerifier: verifier,
    state,
    nonce,
    redirect: verJson.redirect,
  };
}

/**
 * Perform a 100% inline passkey registration on the client's website with zero
 * redirects to the authentication service. Mints 10 single-use recovery codes and an immediate
 * authorization `code` in a single biometric step.
 */
export async function registerInline(opts: InlineRegisterOptions): Promise<InlineAuthResult> {
  const base = opts.apiUrl.replace(/\/$/, "");
  const redirectUri = opts.redirectUri || `${location.origin}/callback`;
  const { verifier, challenge, state, nonce } = await initPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/register/options", {
    client_id: opts.clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.actor ? { actor: opts.actor } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
    ...(opts.inviteToken ? { invite_token: opts.inviteToken } : {}),
  }, opts);
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Failed to initialize inline passkey registration");
  }

  const cred = await navigator.credentials.create({
    publicKey: toCreationOptions(optJson.options),
  });

  const verRes = await fetch(`${base}/v1/inline/register/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: optJson.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as {
    ok?: boolean;
    code?: string;
    redirect?: string;
    recoveryCodes?: string[];
    error?: { message?: string; code?: string };
  };
  if (!verRes.ok || !verJson.ok || !verJson.code || !verJson.redirect) {
    throw apiError(verJson, "Inline passkey registration verification failed");
  }

  return {
    code: verJson.code,
    codeVerifier: verifier,
    state,
    nonce,
    redirect: verJson.redirect,
    recoveryCodes: verJson.recoveryCodes,
  };
}

/**
 * Perform a 100% inline account recovery on the client's website using a `pkr-…`
 * recovery code. Enrolls a new passkey on the same identity (same pairwise `sub`),
 * rotates 10 fresh recovery codes, and returns an authorization `code`.
 */
export async function recoverInline(opts: InlineRecoverOptions): Promise<InlineAuthResult> {
  const base = opts.apiUrl.replace(/\/$/, "");
  const redirectUri = opts.redirectUri || `${location.origin}/callback`;
  const { verifier, challenge, state, nonce } = await initPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/recover/options", {
    client_id: opts.clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
    recovery_code: opts.recoveryCode.trim(),
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.actor ? { actor: opts.actor } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
    ...(opts.revokeExisting === false ? { revoke_existing: false } : {}),
  }, opts);
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Invalid or already used recovery code");
  }

  const cred = await navigator.credentials.create({
    publicKey: toCreationOptions(optJson.options),
  });

  const verRes = await fetch(`${base}/v1/inline/recover/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: optJson.bindToken,
      response: credentialToJSON(cred),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as {
    ok?: boolean;
    code?: string;
    redirect?: string;
    recoveryCodes?: string[];
    error?: { message?: string; code?: string };
  };
  if (!verRes.ok || !verJson.ok || !verJson.code || !verJson.redirect) {
    throw apiError(verJson, "Inline passkey recovery verification failed");
  }

  return {
    code: verJson.code,
    codeVerifier: verifier,
    state,
    nonce,
    redirect: verJson.redirect,
    recoveryCodes: verJson.recoveryCodes,
  };
}

/**
 * Enroll an additional passkey on an already-registered account (e.g. phone +
 * laptop) without touching recovery codes. Two WebAuthn prompts run inline:
 * the user first proves an existing passkey, then creates the new one on the
 * same identity (same pairwise `sub`). Completes with an authorization `code`.
 */
export async function addCredentialInline(
  opts: InlineAddCredentialOptions,
): Promise<InlineAuthResult> {
  const base = opts.apiUrl.replace(/\/$/, "");
  const redirectUri = opts.redirectUri || `${location.origin}/callback`;
  const { verifier, challenge, state, nonce } = await initPkceSession();

  const optRes = await postInlineWithPow(base, "/v1/inline/credentials/add/options", {
    client_id: opts.clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    nonce,
    ...(opts.actionContext ? { action_context: opts.actionContext } : {}),
    ...(opts.actor ? { actor: opts.actor } : {}),
    ...(opts.deviceName ? { device_name: opts.deviceName } : {}),
  }, opts, opts.idToken ? { authorization: `Bearer ${opts.idToken}` } : {});
  const optJson = (await optRes.json().catch(() => ({}))) as {
    requestId?: string;
    bindToken?: string;
    stage?: string;
    options?: Record<string, unknown>;
    error?: { message?: string; code?: string };
  };
  if (!optRes.ok || !optJson.requestId || !optJson.bindToken || !optJson.options) {
    throw apiError(optJson, "Failed to initialize passkey add-credential");
  }

  let createBindToken = optJson.bindToken;
  let createOptions = optJson.options;

  if (optJson.stage !== "create") {
    // Phase 1 — prove possession of an existing passkey on this account.
    const assertion = await navigator.credentials.get({
      publicKey: toRequestOptions(optJson.options),
    });
    const stepRes = await fetch(`${base}/v1/inline/credentials/add/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        requestId: optJson.requestId,
        bindToken: optJson.bindToken,
        response: credentialToJSON(assertion),
      }),
    });
    const stepJson = (await stepRes.json().catch(() => ({}))) as {
      ok?: boolean;
      stage?: string;
      bindToken?: string;
      options?: Record<string, unknown>;
      error?: { message?: string; code?: string };
    };
    if (!stepRes.ok || !stepJson.ok || stepJson.stage !== "create" || !stepJson.bindToken || !stepJson.options) {
      throw apiError(stepJson, "Existing passkey proof failed");
    }
    createBindToken = stepJson.bindToken;
    createOptions = stepJson.options;
  }

  // Phase 2 — create the new passkey for the same user.
  const attestation = await navigator.credentials.create({
    publicKey: toCreationOptions(createOptions),
  });
  const verRes = await fetch(`${base}/v1/inline/credentials/add/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      requestId: optJson.requestId,
      bindToken: createBindToken,
      response: credentialToJSON(attestation),
    }),
  });
  const verJson = (await verRes.json().catch(() => ({}))) as {
    ok?: boolean;
    stage?: string;
    code?: string;
    redirect?: string;
    error?: { message?: string; code?: string };
  };
  if (!verRes.ok || !verJson.ok || verJson.stage !== "complete" || !verJson.code || !verJson.redirect) {
    throw apiError(verJson, "Inline passkey add-credential verification failed");
  }

  return {
    code: verJson.code,
    codeVerifier: verifier,
    state,
    nonce,
    redirect: verJson.redirect,
  };
}

// ── Self-Service Account Management (bearer id_token) ──────────────────

export interface AccountRequestOptions {
  apiUrl: string;
  /**
   * ES256 id_token whose pairwise `sub` is the account being managed. Destructive
   * calls (revoke, rotate, erase) additionally require a fresh `auth_time`
   * claim (≤ 15 minutes old), so complete a fresh sign-in first; the server
   * answers `403 reauth_required` when the token is too old.
   */
  idToken: string;
}

export interface AccountCredentialDescriptor {
  credentialId: string;
  deviceName: string | null;
  transports: string[];
  aaguid: string | null;
  backupEligible: boolean | null;
  backupState: boolean | null;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface AccountCredentialsResponse {
  sub: string;
  username: string | null;
  email: string | null;
  emailVerified: boolean;
  hasPassword: boolean;
  credentials: AccountCredentialDescriptor[];
}

export interface RevokeCredentialResponse {
  ok: true;
  remainingCredentials: number;
}

export interface RotateRecoveryCodesResponse {
  /** Exactly ten fresh single-use pkr-… codes — returned once, then never again. */
  recoveryCodes: string[];
}

export interface EraseAccountResponse {
  ok: true;
  erased: true;
}

async function accountFetch(
  opts: AccountRequestOptions,
  method: "GET" | "POST" | "DELETE",
  path: string,
): Promise<Response> {
  const base = opts.apiUrl.replace(/\/$/, "");
  return fetch(`${base}${path}`, {
    method,
    headers: { authorization: `Bearer ${opts.idToken}` },
  });
}

/** List the signed-in account's passkeys plus username/email/password metadata. */
export async function getAccountCredentials(
  opts: AccountRequestOptions,
): Promise<AccountCredentialsResponse> {
  const res = await accountFetch(opts, "GET", "/v1/inline/account/credentials");
  const json = (await res.json().catch(() => ({}))) as AccountCredentialsResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || typeof json.sub !== "string" || !Array.isArray(json.credentials)) {
    throw apiError(json, "Failed to load account credentials");
  }
  return json;
}

/**
 * Revoke one of the signed-in account's own passkeys. Requires a fresh
 * `auth_time` (≤ 15 min). Fails with `last_credential` (409) when the target
 * is the account's final sign-in method — add another credential or delete
 * the account instead.
 */
export async function revokeAccountCredential(
  opts: AccountRequestOptions & { credentialId: string },
): Promise<RevokeCredentialResponse> {
  const res = await accountFetch(
    opts,
    "DELETE",
    `/v1/inline/account/credentials/${encodeURIComponent(opts.credentialId)}`,
  );
  const json = (await res.json().catch(() => ({}))) as RevokeCredentialResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true) {
    throw apiError(json, "Failed to revoke passkey");
  }
  return json;
}

/**
 * Replace all of the account's recovery codes with ten fresh pkr-… codes.
 * Requires a fresh `auth_time` (≤ 15 min). The new codes are returned exactly
 * once — show them to the user immediately; they cannot be fetched again.
 */
export async function rotateRecoveryCodes(
  opts: AccountRequestOptions,
): Promise<RotateRecoveryCodesResponse> {
  const res = await accountFetch(opts, "POST", "/v1/inline/account/recovery-codes/rotate");
  const json = (await res.json().catch(() => ({}))) as RotateRecoveryCodesResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || !Array.isArray(json.recoveryCodes)) {
    throw apiError(json, "Failed to rotate recovery codes");
  }
  return json;
}

/**
 * Permanently erase the signed-in account (GDPR Art. 17): the user row,
 * passkeys, password credential, recovery codes, email verification rows, and
 * RBAC assignments are deleted. Requires a fresh `auth_time` (≤ 15 min) and is
 * irreversible — clear the RP session afterwards.
 */
export async function deleteAccount(
  opts: AccountRequestOptions,
): Promise<EraseAccountResponse> {
  const res = await accountFetch(opts, "DELETE", "/v1/inline/account");
  const json = (await res.json().catch(() => ({}))) as EraseAccountResponse & {
    error?: { message?: string; code?: string };
  };
  if (!res.ok || json.ok !== true || json.erased !== true) {
    throw apiError(json, "Failed to erase account");
  }
  return json;
}

// ── <komisar-login> Inline-First Custom Element ────────────────────────

// Shield mark used only when integrators opt into the show-badge attribution.
const BRAND_MARK =
  '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.892 6.005C18.194 12.479 14.312 16.87 12 18.95V4c2.182 0 4.781.769 6.892 2.005"/><path d="M23 4c0 8.578-5.071 16.1-11 20C6.071 20.1 1 12.578 1 4c2.828-2.329 7.162-4 11-4 3.847 0 8.172 1.671 11 4m-2.023.971C18.433 3.171 14.942 2 12 2S5.567 3.171 3.023 4.971C3.379 12.463 7.806 18.355 12 21.549c4.194-3.194 8.621-9.086 8.977-16.578"/></svg>';

const COMPONENT_CSS = `
:host {
  display: inline-block;
  --_bg: var(--komisar-bg, #18181b);
  --_bg-hover: var(--komisar-bg-hover, #27272a);
  --_fg: var(--komisar-fg, #fafafa);
  --_muted: var(--komisar-muted, #71717a);
  --_border: var(--komisar-border, 1px solid rgba(255, 255, 255, 0.12));
  --_radius: var(--komisar-radius, 8px);
  --_padding: var(--komisar-padding, 11px 18px);
  --_font-size: var(--komisar-font-size, 14px);
  --_font-weight: var(--komisar-font-weight, 600);
}
:host([hidden]) {
  display: none;
}
:host([disabled]) {
  opacity: 0.55;
  pointer-events: none;
}
.komisar-wrap {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}
button.primary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  width: 100%;
  background: var(--_bg);
  color: var(--_fg);
  border: var(--_border);
  border-radius: var(--_radius);
  padding: var(--_padding);
  font: inherit;
  font-size: var(--_font-size);
  font-weight: var(--_font-weight);
  line-height: 1.25;
  cursor: pointer;
  transition: background 0.15s ease, opacity 0.15s ease;
}
button.primary:hover:not(:disabled) {
  background: var(--_bg-hover);
}
button:focus-visible, input:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
button:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
.links {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  font-size: 12px;
}
button.link {
  background: transparent;
  border: 0;
  padding: 2px 0;
  font: inherit;
  font-size: 12px;
  color: var(--_muted);
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 2px;
}
button.link:hover {
  color: inherit;
}
input.rc-input {
  width: 100%;
  box-sizing: border-box;
  padding: 10px 12px;
  border-radius: var(--_radius);
  border: 1px solid rgba(128, 128, 128, 0.35);
  background: transparent;
  color: inherit;
  font: inherit;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 13px;
}
.status {
  font-size: 12.5px;
  line-height: 1.4;
}
.status.err {
  color: #ef4444;
}
.status.ok {
  color: #22c55e;
}
.codes-panel {
  border: 1px solid rgba(128, 128, 128, 0.3);
  border-radius: var(--_radius);
  padding: 12px;
  font-size: 12.5px;
}
.codes-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 4px 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  margin: 8px 0;
}
.codes-actions {
  display: flex;
  gap: 6px;
  margin-top: 8px;
}
.codes-actions button {
  flex: 1;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid rgba(128, 128, 128, 0.35);
  background: transparent;
  color: inherit;
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.confirm-row {
  display: flex;
  align-items: center;
  gap: 6px;
  margin: 10px 0;
  font-size: 12px;
  cursor: pointer;
  user-select: none;
}
.brand {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  margin-top: 2px;
  font-size: 11px;
  line-height: 1.4;
  color: var(--_muted);
  text-decoration: none;
}
.brand:hover {
  text-decoration: underline;
  text-underline-offset: 2px;
}
.brand svg {
  flex: none;
  width: 12px;
  height: 12px;
  color: var(--komisar-brand, #6d49f0);
}
`;

let sharedSheet: CSSStyleSheet | null = null;
function getSharedSheet(): CSSStyleSheet | null {
  if (sharedSheet) return sharedSheet;
  if (typeof CSSStyleSheet !== "undefined" && "replaceSync" in CSSStyleSheet.prototype) {
    try {
      sharedSheet = new CSSStyleSheet();
      sharedSheet.replaceSync(COMPONENT_CSS);
      return sharedSheet;
    } catch {
      return null;
    }
  }
  return null;
}

export class KomisarLogin extends HTMLElement {
  static get observedAttributes() {
    return [
      "api-url",
      "client-id",
      "redirect-uri",
      "invite-token",
      "label",
      "mode",
      "hide-links",
      "show-badge",
      "disabled",
    ];
  }

  #btn: HTMLButtonElement | null = null;
  #rcInput: HTMLInputElement | null = null;
  #inviteInput: HTMLInputElement | null = null;
  #linksRow: HTMLDivElement | null = null;
  #toggleBtn: HTMLButtonElement | null = null;
  #recoverBtn: HTMLButtonElement | null = null;
  #statusEl: HTMLDivElement | null = null;
  #codesWrap: HTMLDivElement | null = null;
  #brand: HTMLAnchorElement | null = null;
  #busy = false;
  #inviteInputVisible = false;
  #inlineMode: "signin" | "register" | "recover" = "signin";

  constructor() {
    super();
    const root = this.attachShadow({ mode: "open", delegatesFocus: true });
    const sheet = getSharedSheet();
    if (sheet && "adoptedStyleSheets" in root) {
      root.adoptedStyleSheets = [sheet];
    } else {
      const style = document.createElement("style");
      style.textContent = COMPONENT_CSS;
      root.appendChild(style);
    }

    const wrap = document.createElement("div");
    wrap.className = "komisar-wrap";

    const rcInput = document.createElement("input");
    rcInput.type = "text";
    rcInput.className = "rc-input";
    rcInput.placeholder = "Recovery code (pkr-…)";
    rcInput.autocomplete = "off";
    rcInput.style.display = "none";
    rcInput.setAttribute("part", "input");
    wrap.appendChild(rcInput);
    this.#rcInput = rcInput;

    const inviteInput = document.createElement("input");
    inviteInput.type = "text";
    inviteInput.className = "rc-input";
    inviteInput.placeholder = "Invite token (pki_…)";
    inviteInput.autocomplete = "off";
    inviteInput.spellcheck = false;
    inviteInput.style.display = "none";
    inviteInput.setAttribute("part", "input");
    wrap.appendChild(inviteInput);
    this.#inviteInput = inviteInput;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "primary";
    btn.setAttribute("part", "button");
    btn.addEventListener("click", () => void this.start());
    wrap.appendChild(btn);
    this.#btn = btn;

    const linksRow = document.createElement("div");
    linksRow.className = "links";
    linksRow.style.display = "none";

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "link";
    toggleBtn.addEventListener("click", () => {
      this.#inlineMode = this.#inlineMode === "signin" ? "register" : "signin";
      this.#sync();
    });
    linksRow.appendChild(toggleBtn);
    this.#toggleBtn = toggleBtn;

    const recoverBtn = document.createElement("button");
    recoverBtn.type = "button";
    recoverBtn.className = "link";
    recoverBtn.textContent = "Lost your passkey?";
    recoverBtn.addEventListener("click", () => {
      this.#inlineMode = "recover";
      this.#sync();
    });
    linksRow.appendChild(recoverBtn);
    this.#recoverBtn = recoverBtn;

    wrap.appendChild(linksRow);
    this.#linksRow = linksRow;

    const statusEl = document.createElement("div");
    statusEl.className = "status";
    statusEl.setAttribute("role", "status");
    statusEl.setAttribute("aria-live", "polite");
    statusEl.style.display = "none";
    wrap.appendChild(statusEl);
    this.#statusEl = statusEl;

    const codesWrap = document.createElement("div");
    codesWrap.style.display = "none";
    wrap.appendChild(codesWrap);
    this.#codesWrap = codesWrap;

    // Optional open-source attribution badge. Self-hosted integrations are
    // unbranded by default; add the show-badge boolean attribute to render it.
    const brand = document.createElement("a");
    brand.className = "brand";
    brand.href = "https://github.com/EpicQuest-Studios/komisar";
    brand.target = "_blank";
    brand.rel = "noopener noreferrer";
    brand.innerHTML = `${BRAND_MARK}<span>Passkeys by Komisar</span>`;
    brand.style.display = "none";
    wrap.appendChild(brand);
    this.#brand = brand;

    root.appendChild(wrap);
  }

  get apiUrl(): string {
    return this.getAttribute("api-url") ?? "";
  }
  set apiUrl(v: string) {
    if (v) this.setAttribute("api-url", v);
    else this.removeAttribute("api-url");
  }

  get clientId(): string {
    return this.getAttribute("client-id") ?? "";
  }
  set clientId(v: string) {
    if (v) this.setAttribute("client-id", v);
    else this.removeAttribute("client-id");
  }

  get redirectUri(): string {
    return this.getAttribute("redirect-uri") ?? "";
  }
  set redirectUri(v: string) {
    if (v) this.setAttribute("redirect-uri", v);
    else this.removeAttribute("redirect-uri");
  }

  get inviteToken(): string {
    return this.getAttribute("invite-token") ?? "";
  }
  set inviteToken(v: string) {
    if (v) this.setAttribute("invite-token", v);
    else this.removeAttribute("invite-token");
  }

  get label(): string {
    return this.getAttribute("label") ?? "Sign in with a passkey";
  }
  set label(v: string) {
    if (v) this.setAttribute("label", v);
    else this.removeAttribute("label");
  }

  get mode(): string {
    return this.getAttribute("mode") ?? "";
  }
  set mode(v: string) {
    if (v) this.setAttribute("mode", v);
    else this.removeAttribute("mode");
  }

  get showBadge(): boolean {
    return this.hasAttribute("show-badge");
  }
  set showBadge(on: boolean) {
    this.toggleAttribute("show-badge", Boolean(on));
  }

  get disabled(): boolean {
    return this.hasAttribute("disabled");
  }
  set disabled(on: boolean) {
    this.toggleAttribute("disabled", Boolean(on));
  }

  connectedCallback() {
    if (this.mode === "register" || this.mode === "recover") {
      this.#inlineMode = this.mode;
    }
    this.#sync();
  }

  attributeChangedCallback(name: string, oldVal: string | null, newVal: string | null) {
    if (oldVal !== newVal) {
      if (name === "mode" && (newVal === "register" || newVal === "recover" || newVal === "signin")) {
        this.#inlineMode = newVal;
      }
      this.#sync();
    }
  }

  #sync() {
    if (!this.#btn) return;
    const hideLinks = this.hasAttribute("hide-links");
    if (this.#brand) {
      this.#brand.style.display = this.showBadge ? "flex" : "none";
    }

    const m = this.#inlineMode;
    if (m === "register") {
      this.#btn.textContent = this.getAttribute("label") ?? "Create passkey";
      if (this.#rcInput) this.#rcInput.style.display = "none";
      if (this.#toggleBtn) this.#toggleBtn.textContent = "Have a passkey? Sign in";
      if (this.#recoverBtn) this.#recoverBtn.style.display = "none";
    } else if (m === "recover") {
      this.#btn.textContent = "Recover with code";
      if (this.#rcInput) this.#rcInput.style.display = "";
      if (this.#toggleBtn) this.#toggleBtn.textContent = "Back to sign in";
      if (this.#recoverBtn) this.#recoverBtn.style.display = "none";
    } else {
      this.#btn.textContent = this.label;
      if (this.#rcInput) this.#rcInput.style.display = "none";
      if (this.#toggleBtn) this.#toggleBtn.textContent = "Create a passkey";
      if (this.#recoverBtn) this.#recoverBtn.style.display = "";
    }
    if (this.#inviteInput) {
      const attributeToken = this.inviteToken.trim();
      if (attributeToken && !this.#inviteInput.value) this.#inviteInput.value = attributeToken;
      const showInviteInput =
        m === "register" &&
        (this.#inviteInputVisible || Boolean(attributeToken) || Boolean(this.#inviteInput.value));
      this.#inviteInput.style.display = showInviteInput ? "" : "none";
    }
    if (this.#linksRow) {
      this.#linksRow.style.display = hideLinks ? "none" : "flex";
    }
    this.#btn.disabled = this.disabled || this.#busy;
  }

  #setStatus(msg: string, kind: "" | "err" | "ok" = "") {
    if (!this.#statusEl) return;
    if (!msg) {
      this.#statusEl.style.display = "none";
      this.#statusEl.textContent = "";
      return;
    }
    this.#statusEl.style.display = "";
    this.#statusEl.className = `status ${kind}`.trim();
    this.#statusEl.textContent = msg;
  }

  #emitError(message: string, code?: string | undefined) {
    console.error(`<komisar-login>: ${message}`);
    this.#setStatus(message, "err");
    this.dispatchEvent(
      new CustomEvent("komisar-error", {
        detail: { message, ...(code ? { code } : {}) },
        bubbles: true,
        composed: true,
      }),
    );
  }

  #completeInline(result: InlineAuthResult) {
    const ev = new CustomEvent("komisar-success", {
      detail: result,
      bubbles: true,
      composed: true,
      cancelable: true,
    });
    const notCancelled = this.dispatchEvent(ev);
    if (notCancelled) {
      location.href = result.redirect;
    }
  }

  #renderInlineRecoveryCodes(result: InlineAuthResult) {
    const codes = result.recoveryCodes;
    if (!this.#codesWrap || !codes?.length) {
      this.#completeInline(result);
      return;
    }
    if (this.#btn) this.#btn.style.display = "none";
    if (this.#rcInput) this.#rcInput.style.display = "none";
    if (this.#inviteInput) this.#inviteInput.style.display = "none";
    if (this.#linksRow) this.#linksRow.style.display = "none";

    this.#codesWrap.textContent = "";
    this.#codesWrap.style.display = "";

    const panel = document.createElement("div");
    panel.className = "codes-panel";

    const title = document.createElement("div");
    title.style.fontWeight = "600";
    title.textContent = "Save your 10 single-use recovery codes (shown once):";
    panel.appendChild(title);

    const grid = document.createElement("div");
    grid.className = "codes-grid";
    for (const c of codes) {
      const item = document.createElement("code");
      item.textContent = c;
      grid.appendChild(item);
    }
    panel.appendChild(grid);

    const text = codes.join("\n");
    const actions = document.createElement("div");
    actions.className = "codes-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.textContent = "Copy codes";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        copyBtn.textContent = "Copied \u2713";
      } catch {
        copyBtn.textContent = "Select codes above";
      }
    });
    actions.appendChild(copyBtn);

    const dlBtn = document.createElement("button");
    dlBtn.type = "button";
    dlBtn.textContent = "Download .txt";
    dlBtn.addEventListener("click", () => {
      const blob = new Blob([text + "\n"], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "komisar-recovery-codes.txt";
      a.click();
      URL.revokeObjectURL(url);
    });
    actions.appendChild(dlBtn);
    panel.appendChild(actions);

    const confirmLabel = document.createElement("label");
    confirmLabel.className = "confirm-row";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    const span = document.createElement("span");
    span.textContent = "I have saved these recovery codes";
    confirmLabel.appendChild(cb);
    confirmLabel.appendChild(span);
    panel.appendChild(confirmLabel);

    const contBtn = document.createElement("button");
    contBtn.type = "button";
    contBtn.className = "primary";
    contBtn.textContent = "Continue";
    contBtn.disabled = true;
    cb.addEventListener("change", () => {
      contBtn.disabled = !cb.checked;
    });
    contBtn.addEventListener("click", () => {
      this.#completeInline(result);
    });
    panel.appendChild(contBtn);

    this.#codesWrap.appendChild(panel);
  }

  async start() {
    if (this.#busy || this.disabled) return;
    const apiUrl = this.apiUrl.trim();
    const clientId = this.clientId.trim();
    const redirectUri = this.redirectUri.trim() || `${location.origin}/callback`;
    if (!apiUrl || !clientId) {
      this.#emitError("api-url and client-id attributes are required");
      return;
    }

    this.#busy = true;
    this.#setStatus("");
    if (this.#btn) {
      this.#btn.disabled = true;
      this.#btn.setAttribute("aria-busy", "true");
    }

    try {
      const mode = this.#inlineMode;
      if (mode === "register") {
        this.#setStatus("Touch your authenticator to create a passkey…");
        const inviteToken = this.#inviteInput?.value.trim() || this.inviteToken.trim();
        const result = await registerInline({
          apiUrl,
          clientId,
          redirectUri,
          onPowProgress: () => this.#setStatus("Verifying your browser\u2026"),
          ...(inviteToken ? { inviteToken } : {}),
        });
        this.#setStatus("Passkey created.", "ok");
        this.#renderInlineRecoveryCodes(result);
      } else if (mode === "recover") {
        const code = this.#rcInput?.value.trim() ?? "";
        if (!code || code.length < 8) {
          this.#emitError("Enter a valid recovery code (pkr-…)");
          return;
        }
        this.#setStatus("Touch your authenticator to enroll a replacement passkey…");
        const result = await recoverInline({
          apiUrl,
          clientId,
          redirectUri,
          recoveryCode: code,
          onPowProgress: () => this.#setStatus("Verifying your browser\u2026"),
        });
        this.#setStatus("Account recovered.", "ok");
        this.#renderInlineRecoveryCodes(result);
      } else {
        this.#setStatus("Waiting for passkey…");
        const result = await signInInline({
          apiUrl,
          clientId,
          redirectUri,
          onPowProgress: () => this.#setStatus("Verifying your browser\u2026"),
        });
        this.#setStatus("Approved — signing in…", "ok");
        this.#completeInline(result);
      }
    } catch (error) {
      const code = error instanceof KomisarError ? error.code : undefined;
      const message = error instanceof Error ? error.message : "Passkey operation failed";
      if (
        this.#inlineMode === "register" &&
        (code === "invite_required" || code === "invalid_invite")
      ) {
        this.#inviteInputVisible = true;
        this.#sync();
        this.#inviteInput?.focus();
        this.#emitError(
          code === "invite_required"
            ? "Enter your invite token, then try again"
            : "Invite token is invalid, expired, revoked, or already used",
          code,
        );
      } else if (this.#inlineMode === "register" && code === "registration_closed") {
        this.#emitError("Registration is currently closed", code);
      } else {
        this.#emitError(message, code);
      }
    } finally {
      this.#busy = false;
      if (this.#btn) {
        this.#btn.disabled = this.disabled;
        this.#btn.removeAttribute("aria-busy");
      }
    }
  }

}

if (typeof customElements !== "undefined" && !customElements.get("komisar-login")) {
  customElements.define("komisar-login", KomisarLogin);
}
