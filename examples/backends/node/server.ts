import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";

// Komisar relying-party backend: exchange the browser's one-time authorization
// code at POST /v1/token, verify the ES256 id_token against the service JWKS,
// then establish an application-local session.

const API_URL = process.env.KOMISAR_API_URL ?? "http://localhost:3000";
const CLIENT_ID = process.env.KOMISAR_CLIENT_ID ?? "default";
const CLIENT_SECRET = process.env.KOMISAR_CLIENT_SECRET ?? "dev-client-secret-change-me";
const REDIRECT_URI = process.env.KOMISAR_REDIRECT_URI ?? "http://localhost:4000/callback";
const PORT = Number(process.env.PORT ?? 4000);

const JWKS = createRemoteJWKSet(new URL(`${API_URL}/.well-known/jwks.json`));

// Claims minted by POST /v1/token beyond the registered JWT set.
export type KomisarClaims = JWTPayload & {
  acr: string; // urn:komisar:acr:passkey | urn:komisar:acr:password | urn:komisar:acr:email
  rid: string; // auth request id
  amr?: string[]; // ["pop","uv"] passkey | ["pwd"] password | ["otp"] email
  preferred_username?: string;
  email?: string;
  email_verified?: boolean;
  roles?: string[]; // omitted when empty
  groups?: string[]; // omitted when empty
  ctx_hash?: string; // base64url SHA-256 of the ceremony's action_context
  act?: { sub?: string }; // delegated actor
};

interface TokenResponse {
  id_token: string;
  assertion: string; // compatibility alias of id_token
  token_type: "Bearer";
  expires_in: 120;
}

interface ErrorEnvelope {
  error?: { code?: string; message?: string };
}

const sessions = new Map<string, KomisarClaims>();
const MAX_SESSIONS = 1_000;
const SESSION_COOKIE = "komisar_session";

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

function cookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const pair of (req.headers.cookie ?? "").split(";")) {
    const idx = pair.indexOf("=");
    if (idx > 0) out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  }
  return out;
}

// Step 3: exchange the one-time code + PKCE verifier at POST /v1/token.
async function exchangeCode(code: string, codeVerifier: string): Promise<string> {
  const res = await fetch(`${API_URL}/v1/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      code,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier,
    }),
  });
  const body = (await res.json()) as Partial<TokenResponse> & ErrorEnvelope;
  if (!res.ok || !body.id_token) {
    throw new Error(body.error?.message ?? `token exchange failed (${res.status})`);
  }
  return body.id_token;
}

// Step 4: verify signature (ES256 via remote JWKS), iss, aud, exp, and nonce.
async function verifyIdToken(idToken: string, nonce: string): Promise<KomisarClaims> {
  const { payload } = await jwtVerify(idToken, JWKS, {
    issuer: API_URL,
    audience: CLIENT_ID,
    algorithms: ["ES256"],
  });
  if (payload.nonce !== nonce) throw new Error("nonce mismatch");
  return payload as KomisarClaims;
}

// Step 5: create an application-local session. Replace the in-memory Map with
// your real session store; the 120-second id_token itself is not a session.
function createSession(claims: KomisarClaims, secure: boolean): string {
  while (sessions.size >= MAX_SESSIONS) {
    const oldest = sessions.keys().next().value;
    if (oldest === undefined) break;
    sessions.delete(oldest);
  }
  const sid = crypto.randomUUID();
  sessions.set(sid, claims);
  const parts = [
    `${SESSION_COOKIE}=${sid}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=3600",
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  try {
    // Step 2: the browser callback POSTs {code, codeVerifier, nonce} here.
    if (req.method === "POST" && url.pathname === "/api/exchange") {
      const { code, codeVerifier, nonce } = await readJson(req);
      if (typeof code !== "string" || typeof codeVerifier !== "string" || typeof nonce !== "string") {
        return sendJson(res, 400, { error: "code, codeVerifier, and nonce are required" });
      }
      const idToken = await exchangeCode(code, codeVerifier);
      const claims = await verifyIdToken(idToken, nonce);
      const secure = url.protocol === "https:" || req.headers["x-forwarded-proto"] === "https";
      return sendJson(res, 200, { ok: true, claims }, { "set-cookie": createSession(claims, secure) });
    }

    if (req.method === "GET" && url.pathname === "/api/me") {
      const sid = cookies(req)[SESSION_COOKIE];
      const claims = sid ? sessions.get(sid) : undefined;
      if (!claims) return sendJson(res, 401, { error: "not signed in" });
      return sendJson(res, 200, { claims });
    }

    if (req.method === "POST" && url.pathname === "/api/logout") {
      const sid = cookies(req)[SESSION_COOKIE];
      if (sid) sessions.delete(sid);
      return sendJson(res, 200, { ok: true }, { "set-cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0` });
    }

    sendJson(res, 404, { error: "not found" });
  } catch (e) {
    sendJson(res, 400, { error: (e as Error).message });
  }
});

server.listen(PORT, () => {
  console.log(`komisar node example on http://localhost:${PORT} (api=${API_URL})`);
});
