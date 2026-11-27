// Komisar relying-party backend example: exchange the browser's one-time
// authorization code at POST /v1/token, verify the ES256 id_token against the
// service JWKS, then establish an application-local session.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

var (
	apiURL        = envOr("KOMISAR_API_URL", "http://localhost:3000")
	clientID      = envOr("KOMISAR_CLIENT_ID", "default")
	clientSecret  = envOr("KOMISAR_CLIENT_SECRET", "dev-client-secret-change-me")
	redirectURI   = envOr("KOMISAR_REDIRECT_URI", "http://localhost:4000/callback")
	port          = envOr("PORT", "4000")
	jwksURL       = apiURL + "/.well-known/jwks.json"
	httpClient    = &http.Client{Timeout: 10 * time.Second}
	sessionCookie = "komisar_session"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// tokenResponse mirrors the POST /v1/token contract: {id_token, assertion,
// token_type: "Bearer", expires_in: 120} or an {error:{code,message}} envelope.
type tokenResponse struct {
	IDToken   string `json:"id_token"`
	Assertion string `json:"assertion"`
	TokenType string `json:"token_type"`
	ExpiresIn int    `json:"expires_in"`
	Error     *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type exchangeRequest struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"codeVerifier"`
	Nonce        string `json:"nonce"`
}

// Step 3: exchange the one-time code + PKCE verifier at POST /v1/token.
func exchangeCode(ctx context.Context, code, codeVerifier string) (string, error) {
	body, err := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"client_id":     clientID,
		"client_secret": clientSecret,
		"redirect_uri":  redirectURI,
		"code_verifier": codeVerifier,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/v1/token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || tr.IDToken == "" {
		if tr.Error != nil && tr.Error.Message != "" {
			return "", errors.New(tr.Error.Message)
		}
		return "", fmt.Errorf("token exchange failed (%d)", resp.StatusCode)
	}
	return tr.IDToken, nil
}

// Step 4: verify signature (ES256 via the cached remote JWKS), iss, aud, exp,
// and the ceremony nonce.
func verifyIDToken(ctx context.Context, cache *jwk.Cache, idToken, nonce string) (jwt.Token, error) {
	keySet, err := cache.Get(ctx, jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	tok, err := jwt.Parse(
		[]byte(idToken),
		jwt.WithKeySet(keySet, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithIssuer(apiURL),
		jwt.WithAudience(clientID),
	)
	if err != nil {
		return nil, fmt.Errorf("verify id_token: %w", err)
	}
	got, ok := tok.Get("nonce")
	if !ok || got != nonce {
		return nil, errors.New("nonce mismatch")
	}
	return tok, nil
}

// Step 5: an application-local session. Replace the in-memory map with your
// real session store; the 120-second id_token itself is not a session.
var sessions sync.Map // sid -> jwt.Token

func newSessionID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func claimsMap(ctx context.Context, tok jwt.Token) map[string]any {
	m, err := tok.AsMap(ctx)
	if err != nil {
		return map[string]any{"sub": tok.Subject()}
	}
	return m
}

func main() {
	ctx := context.Background()

	cache := jwk.NewCache(ctx)
	if err := cache.Register(jwksURL, jwk.WithMinRefreshInterval(15*time.Minute)); err != nil {
		log.Fatalf("register jwks: %v", err)
	}
	if _, err := cache.Refresh(ctx, jwksURL); err != nil {
		log.Printf("warning: initial JWKS fetch failed (will retry on demand): %v", err)
	}

	mux := http.NewServeMux()

	// Step 2: the browser callback POSTs {code, codeVerifier, nonce} here.
	mux.HandleFunc("POST /api/exchange", func(w http.ResponseWriter, r *http.Request) {
		var in exchangeRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Code == "" || in.CodeVerifier == "" || in.Nonce == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "code, codeVerifier, and nonce are required"})
			return
		}
		idToken, err := exchangeCode(r.Context(), in.Code, in.CodeVerifier)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		tok, err := verifyIDToken(r.Context(), cache, idToken, in.Nonce)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		sid, err := newSessionID()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session failed"})
			return
		}
		sessions.Store(sid, tok)
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookie,
			Value:    sid,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   3600,
			Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "claims": claimsMap(r.Context(), tok)})
	})

	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in"})
			return
		}
		v, ok := sessions.Load(c.Value)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not signed in"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"claims": claimsMap(r.Context(), v.(jwt.Token))})
	})

	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookie); err == nil {
			sessions.Delete(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	log.Printf("komisar go example on http://localhost:%s (api=%s)", port, apiURL)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
