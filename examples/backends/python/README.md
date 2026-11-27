# Komisar backend example — Python

`httpx` + [`PyJWT[crypto]`](https://pyjwt.readthedocs.io) (`PyJWKClient`) for the
`POST /v1/token` code exchange and ES256 `id_token` verification; the demo HTTP
surface is the stdlib `http.server` so there are no framework dependencies. See
[../README.md](../README.md) for the five-step flow and the OIDC auto-discovery
warning.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
KOMISAR_CLIENT_SECRET=your-secret python app.py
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

```python
jwks = jwt.PyJWKClient(f"{API_URL}/.well-known/jwks.json")

resp = httpx.post(f"{API_URL}/v1/token", json={
    "grant_type": "authorization_code",
    "code": code,
    "client_id": CLIENT_ID,
    "client_secret": CLIENT_SECRET,
    "redirect_uri": REDIRECT_URI,
    "code_verifier": code_verifier,
}, timeout=10.0)
id_token = resp.json()["id_token"]

claims = jwt.decode(
    id_token,
    jwks.get_signing_key_from_jwt(id_token).key,
    algorithms=["ES256"],
    audience=CLIENT_ID,
    issuer=API_URL,
)
assert claims["nonce"] == nonce
```

The in-memory `_sessions` dict is for illustration — use your application's
real session store (or framework session middleware when you port this to
Flask/FastAPI/Django) and always compare the `nonce` claim to the value the
browser generated for the ceremony.
