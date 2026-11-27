package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiclient "github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
)

const (
	testClientID      = "default"
	testSecret        = "test-secret"
	testOperatorToken = "test-operator-token"
)

type cliRecordedRequest struct {
	method string
	path   string
	query  url.Values
	body   string
	auth   string
}

type cliHarness struct {
	server   *httptest.Server
	requests []cliRecordedRequest
}

func newCLIHarness(t *testing.T, handler http.HandlerFunc) *cliHarness {
	t.Helper()
	h := &cliHarness{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.requests = append(h.requests, cliRecordedRequest{
			method: r.Method,
			path:   r.URL.Path,
			query:  r.URL.Query(),
			body:   string(body),
			auth:   r.Header.Get("authorization"),
		})
		handler(w, r)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func jsonResponse(t *testing.T, w http.ResponseWriter, status int, payload any) {
	t.Helper()
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode response: %v", err)
	}
}

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func runTestCLI(t *testing.T, h *cliHarness, args []string, env map[string]string, configPath string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rt := &Runtime{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Stdin:      strings.NewReader(""),
		ConfigPath: configPath,
		Env:        func(name string) string { return env[name] },
		IsTTY:      func() bool { return false },
	}
	if h != nil {
		rt.NewClient = func(resolved config.Resolved) (apiclient.OperatorAPI, error) {
			return apiclient.New(resolved.URL, resolved.ClientID, resolved.ClientSecret, resolved.OperatorToken)
		}
	}
	code := Run(context.Background(), args, rt)
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func baseArgs(h *cliHarness) []string {
	return []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "--operator-token", testOperatorToken}
}

func TestRolesListJSONAndQuery(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 200, map[string]any{
			"roles":      []map[string]any{{"name": "admin", "description": nil, "createdAt": 1}},
			"nextCursor": "cursor-2",
		})
	})
	result := runTestCLI(t, h, append(baseArgs(h), "roles", "list", "--limit", "25", "--cursor", "cursor-1", "--sort", "created_at", "--order", "desc", "--q", "adm", "--json"), nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code != 0 {
		t.Fatalf("exit=%d stderr=%s", result.code, result.stderr)
	}
	req := h.requests[0]
	if req.method != http.MethodGet || req.path != "/v1/roles" {
		t.Fatalf("unexpected request %s %s", req.method, req.path)
	}
	for key, want := range map[string]string{"limit": "25", "cursor": "cursor-1", "sort": "created_at", "order": "desc", "q": "adm"} {
		if got := req.query.Get(key); got != want {
			t.Errorf("query %s=%q want %q", key, got, want)
		}
	}
	var payload struct {
		Roles []struct {
			Name        string  `json:"name"`
			Description *string `json:"description"`
		} `json:"roles"`
		NextCursor *string `json:"nextCursor"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("stdout is not JSON: %q: %v", result.stdout, err)
	}
	if len(payload.Roles) != 1 || payload.Roles[0].Name != "admin" || payload.Roles[0].Description != nil || payload.NextCursor == nil || *payload.NextCursor != "cursor-2" {
		t.Fatalf("unexpected JSON payload: %+v", payload)
	}
	if strings.Contains(result.stdout+result.stderr, testSecret) {
		t.Fatal("CLI output leaks client secret")
	}
}

func TestUsersCredentialPasswordAndEraseCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/users/sub-1/credentials" && r.Method == http.MethodGet:
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "credentials": []map[string]any{{"credentialId": "cred-1", "deviceName": "Laptop", "createdAt": 1}}})
		case r.URL.Path == "/v1/users/sub-1/credentials/cred-1" && r.Method == http.MethodDelete:
			jsonResponse(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 1})
		case r.URL.Path == "/v1/inline/password/set":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": "alice", "password_set": true})
		case r.URL.Path == "/v1/users/sub-1" && r.Method == http.MethodDelete:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	creds := runTestCLI(t, h, append(baseArgs(h), "users", "credentials", "alice"), nil, configPath)
	if creds.code != 0 || !strings.Contains(creds.stdout, "cred-1") || !strings.Contains(creds.stdout, "Laptop") {
		t.Fatalf("credentials output: code=%d stdout=%q stderr=%q", creds.code, creds.stdout, creds.stderr)
	}
	revoked := runTestCLI(t, h, append(baseArgs(h), "users", "revoke-credential", "alice", "cred-1", "--json"), nil, configPath)
	if revoked.code != 0 || !strings.Contains(revoked.stdout, "remainingCredentials") {
		t.Fatalf("revoke output: code=%d stdout=%q stderr=%q", revoked.code, revoked.stdout, revoked.stderr)
	}
	password := "user pass:word"
	set := runTestCLI(t, h, append(baseArgs(h), "users", "set-password", "alice", "--username", "alice", "--password", password), nil, configPath)
	if set.code != 0 || !strings.Contains(set.stdout, "password set for user: sub-1") {
		t.Fatalf("set-password output: code=%d stdout=%q stderr=%q", set.code, set.stdout, set.stderr)
	}
	if strings.Contains(set.stdout+set.stderr, password) {
		t.Fatal("set-password output leaks password")
	}
	erased := runTestCLI(t, h, append(baseArgs(h), "users", "erase", "alice"), nil, configPath)
	if erased.code != 0 || !strings.Contains(erased.stdout, "user erased: sub-1") {
		t.Fatalf("erase output: code=%d stdout=%q stderr=%q", erased.code, erased.stdout, erased.stderr)
	}

	seen := map[string]bool{}
	for _, req := range h.requests {
		seen[req.method+" "+req.path] = true
		if req.path == "/v1/inline/password/set" {
			if !strings.HasPrefix(req.auth, "Basic ") {
				t.Errorf("inline endpoint auth = %q, want Basic RP credentials", req.auth)
			}
		} else if req.auth != "Bearer "+testOperatorToken {
			t.Errorf("%s %s auth = %q, want operator bearer", req.method, req.path, req.auth)
		}
	}
	for _, want := range []string{
		"GET /v1/users/resolve",
		"GET /v1/users/sub-1/credentials",
		"DELETE /v1/users/sub-1/credentials/cred-1",
		"POST /v1/inline/password/set",
		"DELETE /v1/users/sub-1",
	} {
		if !seen[want] {
			t.Errorf("missing request %s", want)
		}
	}
}

func TestGroupsInvitesAndAuditCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/groups/eng/roles/admin":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/users/sub-1/groups/eng":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/users/sub-1/groups":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "groups": []string{"eng"}})
		case r.URL.Path == "/v1/invites" && r.Method == http.MethodPost:
			jsonResponse(t, w, 201, map[string]any{"inviteId": "invite-1", "inviteToken": "pki_once", "expiresAt": 2})
		case r.URL.Path == "/v1/invites" && r.Method == http.MethodGet:
			jsonResponse(t, w, 200, map[string]any{"invites": []map[string]any{{"inviteId": "invite-1", "label": "launch", "status": "active", "createdAt": 1, "expiresAt": 2, "consumedAt": nil}}, "nextCursor": nil})
		case r.URL.Path == "/v1/invites/invite-1":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/audit":
			jsonResponse(t, w, 200, map[string]any{"events": []map[string]any{{"id": "audit-1", "actor": "rp:default", "action": "role.created", "target": "role:admin", "ip": nil, "ua": nil, "createdAt": 1}}, "nextCursor": "audit-next"})
		default:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	for _, args := range [][]string{
		{"groups", "add-role", "eng", "admin"},
		{"groups", "add-user", "eng", "alice"},
		{"groups", "user", "alice"},
		{"invites", "create", "--label", "launch", "--expires-in", "60"},
		{"invites", "list", "--status", "active", "--order", "asc"},
		{"invites", "revoke", "invite-1"},
		{"audit", "list", "--limit", "10", "--action", "role.created", "--actor", "rp:default", "--target", "role:admin", "--from", "1", "--to", "2", "--order", "asc"},
	} {
		result := runTestCLI(t, h, append(baseArgs(h), args...), nil, configPath)
		if result.code != 0 {
			t.Errorf("%v failed: code=%d stderr=%q", args, result.code, result.stderr)
		}
	}
	seen := map[string]bool{}
	var auditReq *cliRecordedRequest
	for i, req := range h.requests {
		seen[req.method+" "+req.path] = true
		if req.path == "/v1/audit" {
			auditReq = &h.requests[i]
		}
	}
	for _, want := range []string{
		"PUT /v1/groups/eng/roles/admin",
		"PUT /v1/users/sub-1/groups/eng",
		"GET /v1/users/sub-1/groups",
		"POST /v1/invites",
		"GET /v1/invites",
		"DELETE /v1/invites/invite-1",
	} {
		if !seen[want] {
			t.Errorf("missing request %s", want)
		}
	}
	if auditReq == nil {
		t.Fatal("missing audit request")
	}
	for key, want := range map[string]string{"limit": "10", "action": "role.created", "actor": "rp:default", "target": "role:admin", "from": "1", "to": "2", "order": "asc"} {
		if got := auditReq.query.Get(key); got != want {
			t.Errorf("audit query %s=%q want %q", key, got, want)
		}
	}
}

func TestSystemDiscoveryJWKSStatsAndMetricsCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "service": "komisar-api", "version": "test", "now": "now"})
		case "/readyz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "service": "komisar-api", "version": "test", "db": "up", "now": "now"})
		case "/v1/stats":
			jsonResponse(t, w, 200, map[string]any{"counts": map[string]int{"users": 2, "credentials": 3, "auth_requests_24h": 0, "authorization_codes_active": 0, "assertions_24h": 0, "active_jwks_keys": 1, "email_verifications_pending": 0, "audit_events": 4}})
		case "/.well-known/openid-configuration":
			jsonResponse(t, w, 200, map[string]any{"issuer": "issuer", "token_endpoint": "token", "jwks_uri": "jwks", "registration_mode": "invite", "rp_id_mode": "origin", "acr_values_supported": []string{"urn:komisar:acr:passkey"}})
		case "/.well-known/jwks.json":
			jsonResponse(t, w, 200, map[string]any{"keys": []map[string]any{{"kid": "kid", "alg": "ES256", "use": "sig"}}})
		case "/metrics":
			w.Header().Set("content-type", "text/plain")
			io.WriteString(w, "komisar_users 2\n")
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	status := runTestCLI(t, h, append(baseArgs(h), "status", "--json"), nil, configPath)
	if status.code != 0 || !strings.Contains(status.stdout, "\"health\"") || !strings.Contains(status.stdout, "\"stats\"") {
		t.Fatalf("status output: code=%d stdout=%q stderr=%q", status.code, status.stdout, status.stderr)
	}
	discovery := runTestCLI(t, h, []string{"--url", h.server.URL, "discovery"}, nil, configPath)
	if discovery.code != 0 || !strings.Contains(discovery.stdout, "registration_mode: invite") {
		t.Fatalf("discovery output: code=%d stdout=%q stderr=%q", discovery.code, discovery.stdout, discovery.stderr)
	}
	jwks := runTestCLI(t, h, []string{"--url", h.server.URL, "jwks"}, nil, configPath)
	if jwks.code != 0 || !strings.Contains(jwks.stdout, "kid") {
		t.Fatalf("jwks output: code=%d stdout=%q stderr=%q", jwks.code, jwks.stdout, jwks.stderr)
	}
	metricsDenied := runTestCLI(t, h, []string{"--url", h.server.URL, "metrics"}, nil, configPath)
	if metricsDenied.code != 2 || !strings.Contains(metricsDenied.stderr, "missing operator token") {
		t.Fatalf("metrics without operator token: code=%d stderr=%q", metricsDenied.code, metricsDenied.stderr)
	}
	metrics := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "metrics"}, nil, configPath)
	if metrics.code != 0 || strings.TrimSpace(metrics.stdout) != "komisar_users 2" {
		t.Fatalf("metrics output: code=%d stdout=%q stderr=%q", metrics.code, metrics.stdout, metrics.stderr)
	}
}

func TestOperatorTokenGateAndInlineClientCredentials(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/inline/password/set" {
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": "alice", "password_set": true})
			return
		}
		jsonResponse(t, w, 200, map[string]any{"roles": []any{}, "nextCursor": nil})
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	denied := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "roles", "list"}, nil, configPath)
	if denied.code != 2 || !strings.Contains(denied.stderr, "missing operator token") {
		t.Fatalf("roles without operator token: code=%d stderr=%q", denied.code, denied.stderr)
	}
	if len(h.requests) != 0 {
		t.Fatal("request was sent without an operator token")
	}

	// set-password is the RP-authenticated command and must not demand the
	// operator token.
	set := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "users", "set-password", "alice", "--password", "pw"}, nil, configPath)
	if set.code != 0 {
		t.Fatalf("set-password without operator token: code=%d stderr=%q", set.code, set.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("set-password auth = %q, want Basic RP credentials", got)
	}

	noClient := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "users", "set-password", "alice", "--password", "pw"}, nil, configPath)
	if noClient.code != 2 || !strings.Contains(noClient.stderr, "missing client credentials") {
		t.Fatalf("set-password without client creds: code=%d stderr=%q", noClient.code, noClient.stderr)
	}
}

func TestUsersGetAndVerifyEmailCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/sub-1":
			jsonResponse(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": false,
				"status": "active", "createdAt": 42, "hasPassword": true, "passkeyCount": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/email/verify/start":
			jsonResponse(t, w, 202, map[string]any{"ok": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	get := runTestCLI(t, h, append(baseArgs(h), "users", "get", "sub-1"), nil, configPath)
	if get.code != 0 || !strings.Contains(get.stdout, "sub: sub-1") || !strings.Contains(get.stdout, "passkeyCount: 2") || !strings.Contains(get.stdout, "alice@example.com") {
		t.Fatalf("users get output: code=%d stdout=%q stderr=%q", get.code, get.stdout, get.stderr)
	}
	if got := h.requests[0].auth; got != "Bearer "+testOperatorToken {
		t.Fatalf("users get auth = %q, want operator bearer", got)
	}

	verify := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--sub", "sub-1", "--email", "new@example.com"), nil, configPath)
	if verify.code != 0 || !strings.Contains(verify.stdout, "email verification started: new@example.com -> sub-1") {
		t.Fatalf("verify-email output: code=%d stdout=%q stderr=%q", verify.code, verify.stdout, verify.stderr)
	}
	verifyReq := h.requests[len(h.requests)-1]
	if verifyReq.method != http.MethodPost || verifyReq.path != "/v1/inline/email/verify/start" {
		t.Fatalf("verify-email request = %s %s", verifyReq.method, verifyReq.path)
	}
	if !strings.HasPrefix(verifyReq.auth, "Basic ") {
		t.Fatalf("verify-email auth = %q, want Basic RP credentials", verifyReq.auth)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(verifyReq.body), &body); err != nil || body["sub"] != "sub-1" || body["email"] != "new@example.com" {
		t.Fatalf("verify-email body = %q err=%v", verifyReq.body, err)
	}

	// Without --email the command falls back to the user's stored address.
	fallback := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--sub", "sub-1"), nil, configPath)
	if fallback.code != 0 || !strings.Contains(fallback.stdout, "alice@example.com") {
		t.Fatalf("verify-email fallback: code=%d stdout=%q stderr=%q", fallback.code, fallback.stdout, fallback.stderr)
	}
	var fallbackBody map[string]any
	if err := json.Unmarshal([]byte(h.requests[len(h.requests)-1].body), &fallbackBody); err != nil || fallbackBody["email"] != "alice@example.com" {
		t.Fatalf("fallback body = %q err=%v", h.requests[len(h.requests)-1].body, err)
	}

	missingSub := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--email", "a@b.c"), nil, configPath)
	if missingSub.code != 2 || !strings.Contains(missingSub.stderr, "missing --sub") {
		t.Fatalf("verify-email without --sub: code=%d stderr=%q", missingSub.code, missingSub.stderr)
	}
	noClient := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "users", "verify-email", "--sub", "sub-1", "--email", "a@b.c"}, nil, configPath)
	if noClient.code != 2 || !strings.Contains(noClient.stderr, "missing client credentials") {
		t.Fatalf("verify-email without client creds: code=%d stderr=%q", noClient.code, noClient.stderr)
	}
}

func TestAccountSelfServiceCommandsUseIdToken(t *testing.T) {
	idToken := "test-id-token.jwt"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inline/account/credentials":
			jsonResponse(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": true,
				"hasPassword": false,
				"credentials": []map[string]any{{"credentialId": "cred-1", "deviceName": "Laptop", "createdAt": 1}},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account/credentials/cred-1":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 0})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/account/recovery-codes/rotate":
			jsonResponse(t, w, 200, map[string]any{"recoveryCodes": []string{"pkr_one", "pkr_two"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "erased": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	creds := runTestCLI(t, h, append(baseArgs(h), "account", "credentials", "--id-token", idToken), nil, configPath)
	if creds.code != 0 || !strings.Contains(creds.stdout, "sub: sub-1") || !strings.Contains(creds.stdout, "cred-1") {
		t.Fatalf("account credentials: code=%d stdout=%q stderr=%q", creds.code, creds.stdout, creds.stderr)
	}
	if got := h.requests[0].auth; got != "Bearer "+idToken {
		t.Fatalf("account credentials auth = %q, want bearer id_token", got)
	}
	// KOMISAR_ID_TOKEN supplies the credential when --id-token is omitted.
	envCreds := runTestCLI(t, h, append(baseArgs(h), "account", "credentials"), map[string]string{"KOMISAR_ID_TOKEN": "env-token"}, configPath)
	if envCreds.code != 0 {
		t.Fatalf("account credentials via env: code=%d stderr=%q", envCreds.code, envCreds.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; got != "Bearer env-token" {
		t.Fatalf("env id_token auth = %q", got)
	}
	revoke := runTestCLI(t, h, append(baseArgs(h), "account", "revoke", "cred-1", "--id-token", idToken), nil, configPath)
	if revoke.code != 0 || !strings.Contains(revoke.stdout, "remainingCredentials: 0") {
		t.Fatalf("account revoke: code=%d stdout=%q stderr=%q", revoke.code, revoke.stdout, revoke.stderr)
	}
	rotate := runTestCLI(t, h, append(baseArgs(h), "account", "rotate-recovery-codes", "--id-token", idToken), nil, configPath)
	if rotate.code != 0 || !strings.Contains(rotate.stdout, "pkr_one") || !strings.Contains(rotate.stdout, "pkr_two") {
		t.Fatalf("account rotate: code=%d stdout=%q stderr=%q", rotate.code, rotate.stdout, rotate.stderr)
	}
	deleted := runTestCLI(t, h, append(baseArgs(h), "account", "delete", "--id-token", idToken), nil, configPath)
	if deleted.code != 0 || !strings.Contains(deleted.stdout, "account erased") {
		t.Fatalf("account delete: code=%d stdout=%q stderr=%q", deleted.code, deleted.stdout, deleted.stderr)
	}

	want := []string{
		"GET /v1/inline/account/credentials",
		"GET /v1/inline/account/credentials",
		"DELETE /v1/inline/account/credentials/cred-1",
		"POST /v1/inline/account/recovery-codes/rotate",
		"DELETE /v1/inline/account",
	}
	for i, req := range h.requests {
		if got := req.method + " " + req.path; got != want[i] {
			t.Fatalf("request %d = %s, want %s", i, got, want[i])
		}
	}
	if strings.Contains(creds.stdout+creds.stderr+revoke.stdout+rotate.stdout+deleted.stdout, idToken) {
		t.Fatal("CLI output leaks id_token")
	}

	missing := runTestCLI(t, h, append(baseArgs(h), "account", "credentials"), nil, configPath)
	if missing.code != 2 || !strings.Contains(missing.stderr, "KOMISAR_ID_TOKEN") {
		t.Fatalf("account without token: code=%d stderr=%q", missing.code, missing.stderr)
	}
	unknown := runTestCLI(t, h, append(baseArgs(h), "account", "explode", "--id-token", idToken), nil, configPath)
	if unknown.code != 2 || !strings.Contains(unknown.stderr, "unknown account action") {
		t.Fatalf("account unknown action: code=%d stderr=%q", unknown.code, unknown.stderr)
	}
}

func TestAccountErrorOutputRedactsIdToken(t *testing.T) {
	idToken := "echoed-id-token"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 500, map[string]any{"error": map[string]string{"code": "echo", "message": "echo " + idToken}})
	})
	result := runTestCLI(t, h, []string{"--url", h.server.URL, "account", "credentials", "--id-token", idToken}, nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code == 0 {
		t.Fatal("expected failure")
	}
	if strings.Contains(result.stderr+result.stdout, idToken) {
		t.Fatalf("CLI output leaks id_token: %q %q", result.stderr, result.stdout)
	}
	if !strings.Contains(result.stderr, "echo") {
		t.Fatalf("stderr lost server code: %q", result.stderr)
	}
}

func TestConfigCommandsAndProfilePrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "komisarctl", "config.json")
	rtEnv := map[string]string{}
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 200, map[string]any{"roles": []map[string]any{}, "nextCursor": nil})
	})

	init := runTestCLI(t, nil, []string{"config", "init", "--url", h.server.URL, "--client-id", "default", "--client-secret-env", "PROFILE_SECRET", "--operator-token-env", "PROFILE_TOKEN"}, rtEnv, configPath)
	if init.code != 0 {
		t.Fatalf("config init: code=%d stderr=%q", init.code, init.stderr)
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("config missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "PROFILE_SECRET") || !strings.Contains(string(data), "PROFILE_TOKEN") {
		t.Fatalf("config missing secret/token env indirections: %s", data)
	}

	list := runTestCLI(t, nil, []string{"config", "list"}, rtEnv, configPath)
	if list.code != 0 || !strings.Contains(list.stdout, "env:PROFILE_SECRET") || !strings.Contains(list.stdout, "env:PROFILE_TOKEN") {
		t.Fatalf("config list: code=%d stdout=%q stderr=%q", list.code, list.stdout, list.stderr)
	}
	show := runTestCLI(t, nil, []string{"config", "show", "--json"}, rtEnv, configPath)
	if show.code != 0 {
		t.Fatalf("config show: code=%d stderr=%q", show.code, show.stderr)
	}
	var shown struct {
		ActiveProfile string `json:"activeProfile"`
		Profiles      map[string]struct {
			ClientSecret string `json:"clientSecret"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(show.stdout), &shown); err != nil {
		t.Fatalf("show JSON: %v", err)
	}
	if shown.ActiveProfile != "local" {
		t.Fatalf("active profile = %q", shown.ActiveProfile)
	}

	rtEnv["PROFILE_SECRET"] = testSecret
	rtEnv["PROFILE_TOKEN"] = testOperatorToken
	roles := runTestCLI(t, h, []string{"roles", "list"}, rtEnv, configPath)
	if roles.code != 0 {
		t.Fatalf("roles through profile: code=%d stderr=%q", roles.code, roles.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; got != "Bearer "+testOperatorToken {
		t.Fatalf("profile operator token not used: %q", got)
	}
	if got := h.requests[len(h.requests)-1].query.Get("limit"); got != "50" {
		t.Fatalf("profile/default limit query = %q, want 50", got)
	}

	set := runTestCLI(t, nil, []string{"config", "set", "profile.local.theme", "light"}, rtEnv, configPath)
	if set.code != 0 {
		t.Fatalf("config set: code=%d stderr=%q", set.code, set.stderr)
	}
	use := runTestCLI(t, nil, []string{"config", "use", "local"}, rtEnv, configPath)
	if use.code != 0 || !strings.Contains(use.stdout, "active profile: local") {
		t.Fatalf("config use: code=%d stdout=%q stderr=%q", use.code, use.stdout, use.stderr)
	}
}

func TestNoArgsNonTTYPrintsHelpAndTUICommandLaunches(t *testing.T) {
	var stdout, stderr bytes.Buffer
	called := false
	rt := &Runtime{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Stdin:      strings.NewReader(""),
		ConfigPath: filepath.Join(t.TempDir(), "config.json"),
		Env:        func(string) string { return "" },
		IsTTY:      func() bool { return false },
	}
	if code := Run(context.Background(), nil, rt); code != 0 {
		t.Fatalf("no args code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "komisarctl — operate") {
		t.Fatalf("no-arg non-TTY did not print help: %q", stdout.String())
	}

	rt.IsTTY = func() bool { return true }
	rt.LaunchTUI = func(context.Context, config.Resolved, *config.File, string) error {
		called = true
		return nil
	}
	if code := Run(context.Background(), nil, rt); code != 0 || !called {
		t.Fatalf("TTY no-args did not launch TUI: code=%d called=%t", code, called)
	}
	called = false
	if code := Run(context.Background(), []string{"tui"}, rt); code != 0 || !called {
		t.Fatalf("tui did not launch: code=%d called=%t", code, called)
	}
}

func TestAPIErrorIsRedactedInCLIOutput(t *testing.T) {
	secret := "p%a ss:cret&=+"
	token := "operator-t0k3n"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 500, map[string]any{"error": map[string]string{"code": "echo", "message": "echo " + secret + " " + token}})
	})
	result := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", secret, "--operator-token", token, "roles", "list"}, nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code == 0 {
		t.Fatal("expected failure")
	}
	if strings.Contains(result.stderr, secret) || strings.Contains(result.stderr, token) {
		t.Fatalf("stderr leaks credentials: %q", result.stderr)
	}
	if !strings.Contains(result.stderr, "echo") {
		t.Fatalf("stderr lost server code: %q", result.stderr)
	}
}
