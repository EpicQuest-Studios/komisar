package com.example;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import net.minidev.json.JSONObject;
import net.minidev.json.JSONValue;
import net.minidev.json.parser.ParseException;

/**
 * Komisar relying-party backend example: exchange the browser's one-time
 * authorization code at POST /v1/token, verify the ES256 id_token against the
 * service JWKS (nimbus-jose-jwt), then establish an application-local session.
 *
 * <p>Run: {@code mvn compile exec:java}
 */
public final class KomisarTokenVerifier {

  private static final String API_URL = envOr("KOMISAR_API_URL", "http://localhost:3000");
  private static final String CLIENT_ID = envOr("KOMISAR_CLIENT_ID", "default");
  private static final String CLIENT_SECRET =
      envOr("KOMISAR_CLIENT_SECRET", "dev-client-secret-change-me");
  private static final String REDIRECT_URI =
      envOr("KOMISAR_REDIRECT_URI", "http://localhost:4000/callback");
  private static final int PORT = Integer.parseInt(envOr("PORT", "4000"));
  private static final String SESSION_COOKIE = "komisar_session";

  private static final HttpClient HTTP =
      HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
  private static final SecureRandom RANDOM = new SecureRandom();

  // Application-local sessions. Replace with your real session store; the
  // 120-second id_token itself is not a session.
  private static final Map<String, JWTClaimsSet> SESSIONS = new ConcurrentHashMap<>();

  // Step 4 machinery: ES256 signature verification against the remote JWKS,
  // plus exact iss/aud matching and exp/iat checks (DefaultJWTClaimsVerifier).
  private static final ConfigurableJWTProcessor<SecurityContext> JWT_PROCESSOR = createProcessor();

  private static ConfigurableJWTProcessor<SecurityContext> createProcessor() {
    ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    try {
      RemoteJWKSet<SecurityContext> jwks =
          new RemoteJWKSet<>(URI.create(API_URL + "/.well-known/jwks.json").toURL());
      processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.ES256, jwks));
    } catch (MalformedURLException e) {
      throw new ExceptionInInitializerError(e);
    }
    processor.setJWTClaimsSetVerifier(
        new DefaultJWTClaimsVerifier<>(
            new JWTClaimsSet.Builder().issuer(API_URL).audience(CLIENT_ID).build(),
            new HashSet<>(Arrays.asList("sub", "jti", "iat", "exp"))));
    return processor;
  }

  private static String envOr(String key, String fallback) {
    String value = System.getenv(key);
    return value == null || value.isEmpty() ? fallback : value;
  }

  /** Step 3: exchange the one-time code + PKCE verifier at POST /v1/token. */
  static String exchangeCode(String code, String codeVerifier)
      throws IOException, InterruptedException, ParseException {
    JSONObject body = new JSONObject();
    body.put("grant_type", "authorization_code");
    body.put("code", code);
    body.put("client_id", CLIENT_ID);
    body.put("client_secret", CLIENT_SECRET);
    body.put("redirect_uri", REDIRECT_URI);
    body.put("code_verifier", codeVerifier);

    HttpRequest request =
        HttpRequest.newBuilder(URI.create(API_URL + "/v1/token"))
            .timeout(Duration.ofSeconds(10))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body.toJSONString()))
            .build();
    HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());

    JSONObject parsed = (JSONObject) JSONValue.parseWithException(response.body());
    String idToken = parsed == null ? null : (String) parsed.get("id_token");
    if (response.statusCode() != 200 || idToken == null) {
      JSONObject err = parsed == null ? null : (JSONObject) parsed.get("error");
      String message =
          err != null
              ? (String) err.get("message")
              : "token exchange failed (" + response.statusCode() + ")";
      throw new IllegalArgumentException(message);
    }
    return idToken;
  }

  /** Step 4: verify signature (ES256 via remote JWKS), iss, aud, exp, nonce. */
  static JWTClaimsSet verifyIdToken(String idToken, String nonce) throws Exception {
    JWTClaimsSet claims = JWT_PROCESSOR.process(idToken, null);
    // claims: sub (pairwise), jti, rid, auth_time, acr, amr; optional
    // preferred_username, email/email_verified, roles, groups, ctx_hash, act.
    if (!nonce.equals(claims.getStringClaim("nonce"))) {
      throw new IllegalArgumentException("nonce mismatch");
    }
    return claims;
  }

  private static void sendJson(HttpExchange ex, int status, String json, String setCookie)
      throws IOException {
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    ex.getResponseHeaders().set("Content-Type", "application/json");
    if (setCookie != null) {
      ex.getResponseHeaders().add("Set-Cookie", setCookie);
    }
    ex.sendResponseHeaders(status, bytes.length);
    try (OutputStream out = ex.getResponseBody()) {
      out.write(bytes);
    }
  }

  private static String sessionId(HttpExchange ex) {
    String header = ex.getRequestHeaders().getFirst("Cookie");
    if (header == null) {
      return null;
    }
    for (String part : header.split(";")) {
      int idx = part.indexOf('=');
      if (idx > 0 && part.substring(0, idx).trim().equals(SESSION_COOKIE)) {
        return part.substring(idx + 1).trim();
      }
    }
    return null;
  }

  private static String newSessionId() {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static boolean isSecure(HttpExchange ex) {
    return "https".equalsIgnoreCase(ex.getRequestURI().getScheme())
        || "https".equalsIgnoreCase(ex.getRequestHeaders().getFirst("X-Forwarded-Proto"));
  }

  public static void main(String[] args) throws IOException {
    HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);

    // Step 2: the browser callback POSTs {code, codeVerifier, nonce} here.
    server.createContext(
        "/api/exchange",
        ex -> {
          if (!"POST".equals(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"method not allowed\"}", null);
            return;
          }
          try {
            JSONObject in =
                (JSONObject)
                    JSONValue.parseWithException(
                        new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String code = in == null ? null : (String) in.get("code");
            String codeVerifier = in == null ? null : (String) in.get("codeVerifier");
            String nonce = in == null ? null : (String) in.get("nonce");
            if (code == null || codeVerifier == null || nonce == null) {
              sendJson(
                  ex,
                  400,
                  "{\"error\":\"code, codeVerifier, and nonce are required\"}",
                  null);
              return;
            }
            JWTClaimsSet claims = verifyIdToken(exchangeCode(code, codeVerifier), nonce);
            String sid = newSessionId();
            SESSIONS.put(sid, claims);

            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("claims", claims.toJSONObject());
            String cookie =
                SESSION_COOKIE
                    + "="
                    + sid
                    + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600"
                    + (isSecure(ex) ? "; Secure" : "");
            sendJson(ex, 200, out.toJSONString(), cookie);
          } catch (Exception e) {
            JSONObject out = new JSONObject();
            out.put("error", e.getMessage());
            sendJson(ex, 400, out.toJSONString(), null);
          }
        });

    server.createContext(
        "/api/me",
        ex -> {
          String sid = sessionId(ex);
          JWTClaimsSet claims = sid == null ? null : SESSIONS.get(sid);
          if (claims == null) {
            sendJson(ex, 401, "{\"error\":\"not signed in\"}", null);
            return;
          }
          JSONObject out = new JSONObject();
          out.put("claims", claims.toJSONObject());
          sendJson(ex, 200, out.toJSONString(), null);
        });

    server.createContext(
        "/api/logout",
        ex -> {
          String sid = sessionId(ex);
          if (sid != null) {
            SESSIONS.remove(sid);
          }
          sendJson(
              ex,
              200,
              "{\"ok\":true}",
              SESSION_COOKIE + "=; Path=/; HttpOnly; Max-Age=0");
        });

    server.start();
    System.out.printf(
        "komisar java example on http://localhost:%d (api=%s)%n", PORT, API_URL);
  }
}
