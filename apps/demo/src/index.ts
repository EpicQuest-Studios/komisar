import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";

const API_URL = process.env.KOMISAR_API_URL ?? "http://localhost:3000";
const CLIENT_ID = process.env.KOMISAR_CLIENT_ID ?? "default";
const SECRET = process.env.KOMISAR_CLIENT_SECRET ?? "dev-client-secret-change-me";
const PORT = Number(process.env.PORT ?? 4000);

// Stock-library integration — the same path documented for relying parties:
// POST /v1/token for the code exchange, jose + JWKS for assertion verification.
const JWKS = createRemoteJWKSet(new URL(`${API_URL}/.well-known/jwks.json`));
type KomisarClaims = JWTPayload & { acr: string; rid: string };
const MAX_SESSIONS = 1_000;
const sessions = new Map<string, KomisarClaims>();

const esc = (s: string) =>
  s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

const page = (title: string, body: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · demo rp</title>
<script type="module" src="/vendor/komisar.js"></script>
<style>
  *,*::before,*::after{box-sizing:border-box}
  body{background:#0b0e14;color:#e6e9ef;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;-webkit-font-smoothing:antialiased}
  .card{background:#131722;border:1px solid #232a3a;border-radius:12px;padding:32px;max-width:520px;width:100%}
  h1{font-size:18px;font-weight:600;letter-spacing:-.02em;margin:0 0 6px}.sub{color:#8b93a7;font-size:13px;line-height:1.55;margin:0 0 20px}
  a{color:#4f7cff} code{background:#1c2233;padding:2px 6px;border-radius:4px;font-size:12px;word-break:break-all}
  pre{background:#1c2233;padding:12px;border-radius:8px;font-size:12px;overflow:auto}
</style></head><body><main class="card">${body}</main></body></html>`;

const app = new Hono();

app.get("/vendor/komisar.js", (c) => {
  const path = filePathForSdk();
  return c.body(readFileSync(path), 200, {
    "content-type": "text/javascript; charset=utf-8",
    "cache-control": "no-store",
  });
});

function filePathForSdk(): string {
  return fileURLToPath(new URL("../../../sdks/web/dist/komisar.mjs", import.meta.url));
}

app.get("/", (c) => {
  const sid = getCookie(c)["komisar_demo"];
  if (sid && sessions.has(sid)) return c.redirect("/app");
  const origin = new URL(c.req.url).origin;
  return c.html(
    page(
      "login",
      `<h1>Demo relying-party site</h1>
<p class="sub">Origin: <code>${esc(origin)}</code> — background passkey broker: <code>${esc(API_URL)}</code>. Zero password, zero email, zero redirect out of this site.</p>
<komisar-login api-url="${esc(API_URL)}" client-id="${esc(CLIENT_ID)}" redirect-uri="${esc(origin)}/callback"></komisar-login>`,
    ),
  );
});

app.get("/callback", (c) =>
  c.html(
    page(
      "signing in",
      `<h1>Completing sign-in…</h1><p class="sub" id="st">verifying with the server</p>
<p class="sub" id="retry" style="display:none"><a href="/">Try again</a></p>
<script type="module">
  import { consumePending } from '/vendor/komisar.js';
  const st = document.getElementById('st');
  try {
    const q = new URLSearchParams(location.search);
    if (q.get('error')) throw new Error(q.get('error'));
    const code = q.get('code'), state = q.get('state');
    const pending = consumePending(state ?? undefined);
    if (!code || !pending || pending.state !== state) throw new Error('state mismatch or expired login');
    const r = await fetch('/api/exchange', {method:'POST',headers:{'content-type':'application/json'},
      body: JSON.stringify({code, codeVerifier: pending.codeVerifier, nonce: pending.nonce})});
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || 'exchange failed');
    location.href = '/app';
  } catch (e) {
    st.textContent = e.message;
    st.style.color = '#ff6b6b';
    document.getElementById('retry').style.display = '';
  }
</script>`,
    ),
  ),
);

app.post("/api/exchange", async (c) => {
  const { code, codeVerifier, nonce } = (await c.req.json()) as {
    code?: string;
    codeVerifier?: string;
    nonce?: string;
  };
  if (!code || !codeVerifier || !nonce) return c.json({ error: "bad request" }, 400);
  try {
    const res = await fetch(`${API_URL}/v1/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        client_id: CLIENT_ID,
        client_secret: SECRET,
        redirect_uri: `${new URL(c.req.url).origin}/callback`,
        code_verifier: codeVerifier,
      }),
    });
    const tokens = (await res.json()) as { id_token?: string; error?: { message?: string } };
    if (!res.ok || !tokens.id_token) {
      throw new Error(tokens.error?.message ?? `token exchange ${res.status}`);
    }
    const { payload } = await jwtVerify(tokens.id_token, JWKS, {
      issuer: API_URL,
      audience: CLIENT_ID,
      algorithms: ["ES256"],
    });
    if (payload.nonce !== nonce) throw new Error("nonce mismatch");
    const claims = payload as KomisarClaims;
    while (sessions.size >= MAX_SESSIONS) {
      const oldest = sessions.keys().next().value;
      if (oldest === undefined) break;
      sessions.delete(oldest);
    }
    const sid = crypto.randomUUID();
    sessions.set(sid, claims);
    setCookie(c, "komisar_demo", sid, {
      httpOnly: true,
      secure: new URL(c.req.url).protocol === "https:",
      sameSite: "Lax",
      path: "/",
      maxAge: 3600,
    });
    return c.json({ ok: true });
  } catch (e) {
    return c.json({ error: (e as Error).message }, 400);
  }
});

app.get("/app", (c) => {
  const sid = getCookie(c)["komisar_demo"];
  const claims = sid ? sessions.get(sid) : undefined;
  if (!claims) return c.redirect("/");
  return c.html(
    page(
      "signed in",
      `<h1>Signed in ✓</h1>
<p class="sub">Your pairwise subject (unlinkable across sites):</p>
<code>${esc(claims.sub ?? "")}</code>
<pre>${esc(JSON.stringify(claims, null, 2))}</pre>
<form method="post" action="/logout" style="margin:0"><p class="sub"><button type="submit" style="background:none;border:0;padding:0;color:#4f7cff;font:inherit;cursor:pointer;text-decoration:underline">log out</button> · session is local to this demo site</p></form>`,
    ),
  );
});

const handleLogout = (c: Parameters<typeof getCookie>[0]) => {
  const sid = getCookie(c)["komisar_demo"];
  if (sid) sessions.delete(sid);
  deleteCookie(c, "komisar_demo", { path: "/" });
  return c.redirect("/");
};

app.post("/logout", handleLogout);
app.get("/logout", handleLogout);

serve({ fetch: app.fetch, port: PORT, hostname: "0.0.0.0" }, (info) => {
  console.log(`demo rp on http://localhost:${info.port} (api=${API_URL})`);
});
