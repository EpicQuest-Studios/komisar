# Komisar backend example — Go

`net/http` relying-party backend using [`github.com/lestrrat-go/jwx/v2`](https://github.com/lestrrat-go/jwx)
(`jwk.Cache` + `jwt.Parse`) for the `POST /v1/token` code exchange and ES256
`id_token` verification. See [../README.md](../README.md) for the five-step
flow and the OIDC auto-discovery warning.

## Run

```bash
go mod download
KOMISAR_CLIENT_SECRET=your-secret go run .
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

```go
cache := jwk.NewCache(ctx)
cache.Register(apiURL+"/.well-known/jwks.json", jwk.WithMinRefreshInterval(15*time.Minute))
keySet, _ := cache.Get(ctx, jwksURL)

tok, err := jwt.Parse([]byte(idToken),
    jwt.WithKeySet(keySet, jws.WithInferAlgorithmFromKey(true)),
    jwt.WithValidate(true),
    jwt.WithIssuer(apiURL),
    jwt.WithAudience(clientID),
)
```

`jws.WithInferAlgorithmFromKey(true)` pins verification to the JWK's `alg`
(Komisar publishes ES256 keys only). The `sync.Map` session store is for
illustration — use your application's real session store and always compare
the `nonce` claim to the value the browser generated for the ceremony.
