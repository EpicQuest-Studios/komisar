# Komisar backend example — Node.js

Dependency-light relying-party backend: `node:http` + [`jose`](https://www.npmjs.com/package/jose)
for the `POST /v1/token` code exchange and ES256 `id_token` verification against
`/.well-known/jwks.json`. See [../README.md](../README.md) for the five-step
flow and the OIDC auto-discovery warning.

## Run

```bash
npm install
npm run build
KOMISAR_CLIENT_SECRET=your-secret npm start
# or: npm run typecheck
```

Environment: `KOMISAR_API_URL` (default `http://localhost:3000`),
`KOMISAR_CLIENT_ID` (default `default`), `KOMISAR_CLIENT_SECRET` (default
`dev-client-secret-change-me`), `KOMISAR_REDIRECT_URI` (default
`http://localhost:4000/callback`), `PORT` (default `4000`).

## Endpoints

- `POST /api/exchange` — body `{ "code", "codeVerifier", "nonce" }` from the
  browser callback; returns `{ ok, claims }` and sets an `HttpOnly`
  `komisar_session` cookie.
- `GET /api/me` — returns the verified claims for the session cookie.
- `POST /api/logout` — clears the session.

## The core of it

```ts
const JWKS = createRemoteJWKSet(new URL(`${API_URL}/.well-known/jwks.json`));

const res = await fetch(`${API_URL}/v1/token`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    grant_type: "authorization_code",
    code, client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
    redirect_uri: REDIRECT_URI, code_verifier: codeVerifier,
  }),
});
const { id_token } = await res.json();

const { payload } = await jwtVerify(id_token, JWKS, {
  issuer: API_URL, audience: CLIENT_ID, algorithms: ["ES256"],
});
if (payload.nonce !== nonce) throw new Error("nonce mismatch");
```

The in-memory session `Map` is for illustration — use your application's real
session store and always compare the `nonce` claim to the value the browser
generated for the ceremony.
