# Komisar backend example — Java

`java.net.http.HttpClient` for the `POST /v1/token` code exchange and
[`com.nimbusds:nimbus-jose-jwt`](https://connect2id.com/products/nimbus-jose-jwt)
(`ConfigurableJWTProcessor` + `RemoteJWKSet`) for ES256 `id_token`
verification. The demo HTTP surface is the JDK's built-in
`com.sun.net.httpserver`. See [../README.md](../README.md) for the five-step
flow and the OIDC auto-discovery warning.

## Run

Requires JDK 17+ and Maven.

```bash
KOMISAR_CLIENT_SECRET=your-secret mvn compile exec:java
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

```java
ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
    JWSAlgorithm.ES256,
    new RemoteJWKSet<>(URI.create(API_URL + "/.well-known/jwks.json").toURL())));
processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
    new JWTClaimsSet.Builder().issuer(API_URL).audience(CLIENT_ID).build(),
    Set.of("sub", "jti", "iat", "exp")));

JWTClaimsSet claims = processor.process(idToken, null);
if (!nonce.equals(claims.getStringClaim("nonce"))) throw new IllegalStateException("nonce mismatch");
```

`RemoteJWKSet` caches and re-fetches keys on unknown `kid` automatically. The
`ConcurrentHashMap` session store is for illustration — use your application's
real session store (or your framework's session support when you port this to
Spring/Jakarta EE) and always compare the `nonce` claim to the value the
browser generated for the ceremony.
