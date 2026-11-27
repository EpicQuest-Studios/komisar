package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func strptr(value string) *string { return &value }

type recordedRequest struct {
	method        string
	path          string
	query         url.Values
	body          string
	authorization string
}

type harness struct {
	server   *httptest.Server
	client   *Client
	requests []recordedRequest
}

func newHarness(t *testing.T, handler func(w http.ResponseWriter, r *http.Request), clientID, secret, operatorToken string) *harness {
	t.Helper()
	h := &harness{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.requests = append(h.requests, recordedRequest{
			method:        r.Method,
			path:          r.URL.Path,
			query:         r.URL.Query(),
			body:          string(body),
			authorization: r.Header.Get("authorization"),
		})
		handler(w, r)
	}))
	t.Cleanup(h.server.Close)
	c, err := New(h.server.URL, clientID, secret, operatorToken)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.client = c
	return h
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, payload any) {
	t.Helper()
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("write json: %v", err)
	}
}

func TestBasicAuthorizationMatchesPercentEncodedCompatibilityConvention(t *testing.T) {
	clientID := "id with:space"
	secret := "p%a ss:cret&=+"
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": nil, "password_set": true})
	}, clientID, secret, "op-token")
	// RP client credentials only remain on the /v1/inline/* surface.
	_, err := h.client.SetPassword(context.Background(), PasswordSetRequest{Sub: "sub-1", Password: "pw"})
	if err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	auth := h.requests[0].authorization
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("missing Basic authorization: %q", auth)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if err != nil {
		t.Fatalf("decode basic: %v", err)
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		t.Fatalf("decoded authorization lacks colon: %q", decoded)
	}
	gotID, err := url.PathUnescape(parts[0])
	if err != nil {
		t.Fatalf("unescape id: %v", err)
	}
	gotSecret, err := url.PathUnescape(parts[1])
	if err != nil {
		t.Fatalf("unescape secret: %v", err)
	}
	if gotID != clientID || gotSecret != secret {
		t.Fatalf("round-trip mismatch: %q / %q", gotID, gotSecret)
	}
	if strings.Contains(string(decoded), "p%a ss:cret&=+") {
		t.Fatal("secret was not percent-encoded before base64")
	}
}

func TestOperatorEndpointsSendBearerTokenWhileInlineSendsBasic(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users":
			writeJSON(t, w, 200, map[string]any{"users": []any{}, "nextCursor": nil})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/password/set":
			writeJSON(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": nil, "password_set": true})
		default:
			writeJSON(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	if _, err := h.client.ListUsers(ctx, PageOptions{}); err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if _, err := h.client.SetPassword(ctx, PasswordSetRequest{Sub: "sub-1", Password: "pw"}); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if got := h.requests[0].authorization; got != "Bearer op-token" {
		t.Fatalf("operator endpoint auth = %q, want bearer token", got)
	}
	if got := h.requests[1].authorization; !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("inline endpoint auth = %q, want Basic", got)
	}
}

func TestListUsersBuildsCompleteQueryAndParsesNullableMetadata(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 200, map[string]any{
			"users": []map[string]any{{
				"sub": "sub-1", "username": nil, "email": nil, "emailVerified": false,
				"status": "active", "createdAt": 1234, "hasPassword": false, "passkeyCount": 2,
			}},
			"nextCursor": "next",
		})
	}, "id", "secret", "op-token")
	out, err := h.client.ListUsers(context.Background(), PageOptions{
		Limit: 25, Cursor: "cursor-1", Sort: "username", Order: "desc", Status: "active", Q: "alice",
	})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	req := h.requests[0]
	if req.method != http.MethodGet || req.path != "/v1/users" {
		t.Fatalf("unexpected request: %s %s", req.method, req.path)
	}
	for key, want := range map[string]string{
		"limit": "25", "cursor": "cursor-1", "sort": "username", "order": "desc", "status": "active", "q": "alice",
	} {
		if got := req.query.Get(key); got != want {
			t.Errorf("query %s = %q, want %q", key, got, want)
		}
	}
	if len(out.Users) != 1 || out.Users[0].Username != nil || out.Users[0].PasskeyCount != 2 || out.NextCursor == nil || *out.NextCursor != "next" {
		t.Fatalf("unexpected user list: %+v", out)
	}
}

func TestUserCredentialAndPasswordEndpoints(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/resolve":
			writeJSON(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/sub-1/credentials":
			writeJSON(t, w, 200, map[string]any{"sub": "sub-1", "credentials": []map[string]any{{"credentialId": "cred-1", "createdAt": 1}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/users/sub-1/credentials/cred-1":
			writeJSON(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 1})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/password/set":
			writeJSON(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": "alice", "password_set": true})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/users/sub-1":
			writeJSON(t, w, 200, map[string]any{"ok": true})
		default:
			writeJSON(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	resolved, err := h.client.ResolveUser(ctx, "alice")
	if err != nil || resolved.Sub != "sub-1" {
		t.Fatalf("ResolveUser: %+v %v", resolved, err)
	}
	credentials, err := h.client.ListCredentials(ctx, resolved.Sub)
	if err != nil || len(credentials.Credentials) != 1 {
		t.Fatalf("ListCredentials: %+v %v", credentials, err)
	}
	revoked, err := h.client.RevokeCredential(ctx, resolved.Sub, "cred-1")
	if err != nil || !revoked.OK || revoked.RemainingCredentials != 1 {
		t.Fatalf("RevokeCredential: %+v %v", revoked, err)
	}
	set, err := h.client.SetPassword(ctx, PasswordSetRequest{Sub: resolved.Sub, Username: "alice", Password: "user-password"})
	if err != nil || !set.PasswordSet {
		t.Fatalf("SetPassword: %+v %v", set, err)
	}
	var setBody map[string]any
	if err := json.Unmarshal([]byte(h.requests[3].body), &setBody); err != nil {
		t.Fatalf("password body json: %v", err)
	}
	if setBody["password"] != "user-password" || setBody["sub"] != "sub-1" {
		t.Fatalf("unexpected password body: %v", setBody)
	}
	if err := h.client.EraseUser(ctx, resolved.Sub); err != nil {
		t.Fatalf("EraseUser: %v", err)
	}
	methods := []string{}
	for _, req := range h.requests {
		methods = append(methods, req.method+" "+req.path)
	}
	want := []string{
		"GET /v1/users/resolve",
		"GET /v1/users/sub-1/credentials",
		"DELETE /v1/users/sub-1/credentials/cred-1",
		"POST /v1/inline/password/set",
		"DELETE /v1/users/sub-1",
	}
	for i := range want {
		if methods[i] != want[i] {
			t.Errorf("request %d = %s, want %s", i, methods[i], want[i])
		}
	}
}

func TestRBACEndpointsCoverRolesGroupsAndAssignments(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/roles") && r.Method == http.MethodGet:
			writeJSON(t, w, 200, map[string]any{"roles": []map[string]any{{"name": "admin", "description": nil, "createdAt": 1}}, "nextCursor": nil})
		case r.URL.Path == "/v1/roles" && r.Method == http.MethodPost:
			writeJSON(t, w, 201, map[string]any{"name": "admin", "description": nil, "createdAt": 1})
		case strings.HasPrefix(r.URL.Path, "/v1/groups") && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/roles"):
			writeJSON(t, w, 200, map[string]any{"group": "eng", "roles": []string{"admin"}})
		case strings.HasPrefix(r.URL.Path, "/v1/groups") && r.Method == http.MethodGet:
			writeJSON(t, w, 200, map[string]any{"groups": []map[string]any{{"name": "eng", "description": nil, "createdAt": 1}}, "nextCursor": nil})
		case r.URL.Path == "/v1/groups" && r.Method == http.MethodPost:
			writeJSON(t, w, 201, map[string]any{"name": "eng", "description": nil, "createdAt": 1})
		case strings.Contains(r.URL.Path, "/roles") && r.Method == http.MethodGet:
			writeJSON(t, w, 200, map[string]any{"sub": "sub-1", "roles": []string{"admin"}, "directRoles": []string{"admin"}})
		case strings.Contains(r.URL.Path, "/groups") && r.Method == http.MethodGet:
			writeJSON(t, w, 200, map[string]any{"sub": "sub-1", "groups": []string{"eng"}})
		default:
			writeJSON(t, w, 200, map[string]any{"ok": true})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	if _, err := h.client.ListRoles(ctx, PageOptions{Q: "adm"}); err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if _, err := h.client.CreateRole(ctx, "admin", "Administrators"); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if err := h.client.DeleteRole(ctx, "admin"); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}
	if _, err := h.client.ListGroups(ctx, PageOptions{}); err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if _, err := h.client.CreateGroup(ctx, "eng", "Engineering"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := h.client.DeleteGroup(ctx, "eng"); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	if roles, err := h.client.ListGroupRoles(ctx, "eng"); err != nil || len(roles.Roles) != 1 {
		t.Fatalf("ListGroupRoles: %+v %v", roles, err)
	}
	if err := h.client.AssignGroupRole(ctx, "eng", "admin"); err != nil {
		t.Fatalf("AssignGroupRole: %v", err)
	}
	if err := h.client.RemoveGroupRole(ctx, "eng", "admin"); err != nil {
		t.Fatalf("RemoveGroupRole: %v", err)
	}
	if roles, err := h.client.GetUserRoles(ctx, "sub-1"); err != nil || len(roles.Roles) != 1 {
		t.Fatalf("GetUserRoles: %+v %v", roles, err)
	}
	if err := h.client.AssignUserRole(ctx, "sub-1", "admin"); err != nil {
		t.Fatalf("AssignUserRole: %v", err)
	}
	if err := h.client.RevokeUserRole(ctx, "sub-1", "admin"); err != nil {
		t.Fatalf("RevokeUserRole: %v", err)
	}
	if groups, err := h.client.GetUserGroups(ctx, "sub-1"); err != nil || len(groups.Groups) != 1 {
		t.Fatalf("GetUserGroups: %+v %v", groups, err)
	}
	if err := h.client.AddUserGroup(ctx, "sub-1", "eng"); err != nil {
		t.Fatalf("AddUserGroup: %v", err)
	}
	if err := h.client.RemoveUserGroup(ctx, "sub-1", "eng"); err != nil {
		t.Fatalf("RemoveUserGroup: %v", err)
	}

	seen := map[string]bool{}
	for _, req := range h.requests {
		seen[req.method+" "+req.path] = true
	}
	for _, want := range []string{
		"DELETE /v1/roles/admin",
		"DELETE /v1/groups/eng",
		"GET /v1/groups/eng/roles",
		"PUT /v1/groups/eng/roles/admin",
		"DELETE /v1/groups/eng/roles/admin",
		"GET /v1/users/sub-1/roles",
		"PUT /v1/users/sub-1/roles/admin",
		"DELETE /v1/users/sub-1/roles/admin",
		"GET /v1/users/sub-1/groups",
		"PUT /v1/users/sub-1/groups/eng",
		"DELETE /v1/users/sub-1/groups/eng",
	} {
		if !seen[want] {
			t.Errorf("missing request %s", want)
		}
	}
}

func TestInvitesAuditSystemAndMetricsEndpoints(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			writeJSON(t, w, 200, map[string]any{"status": "ok", "service": "komisar-api", "version": "test", "now": "now"})
		case "/readyz":
			writeJSON(t, w, 503, map[string]any{"status": "degraded", "service": "komisar-api", "version": "test", "db": "down", "now": "now"})
		case "/.well-known/openid-configuration":
			writeJSON(t, w, 200, map[string]any{"issuer": "issuer", "token_endpoint": "token", "jwks_uri": "jwks", "registration_mode": "invite", "acr_values_supported": []string{"urn:komisar:acr:passkey"}})
		case "/.well-known/jwks.json":
			writeJSON(t, w, 200, map[string]any{"keys": []map[string]any{{"kid": "kid", "alg": "ES256", "use": "sig"}}})
		case "/v1/stats":
			writeJSON(t, w, 200, map[string]any{"counts": map[string]int{"users": 2, "credentials": 3, "auth_requests_24h": 4, "authorization_codes_active": 5, "assertions_24h": 6, "active_jwks_keys": 1, "email_verifications_pending": 0, "audit_events": 7}})
		case "/metrics":
			w.Header().Set("content-type", "text/plain")
			fmt.Fprint(w, "komisar_users 2\n")
		case "/v1/invites":
			if r.Method == http.MethodPost {
				writeJSON(t, w, 201, map[string]any{"inviteId": "invite-1", "inviteToken": "pki_test", "expiresAt": 2})
			} else {
				writeJSON(t, w, 200, map[string]any{"invites": []map[string]any{{"inviteId": "invite-1", "label": nil, "status": "active", "createdAt": 1, "expiresAt": 2, "consumedAt": nil}}, "nextCursor": nil})
			}
		case "/v1/invites/invite-1":
			writeJSON(t, w, 200, map[string]any{"ok": true})
		case "/v1/audit":
			writeJSON(t, w, 200, map[string]any{"events": []map[string]any{{"id": "audit-1", "actor": "rp:default", "action": "role.created", "target": nil, "ip": nil, "ua": nil, "createdAt": 1}}, "nextCursor": nil})
		default:
			writeJSON(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	if health, err := h.client.Health(ctx); err != nil || health.Status != "ok" {
		t.Fatalf("Health: %+v %v", health, err)
	}
	ready, err := h.client.Ready(ctx)
	if err != nil || ready.Status != "degraded" || ready.StatusCode != 503 {
		t.Fatalf("Ready: %+v %v", ready, err)
	}
	if discovery, err := h.client.Discovery(ctx); err != nil || discovery.RegistrationMode != "invite" {
		t.Fatalf("Discovery: %+v %v", discovery, err)
	}
	if jwks, err := h.client.JWKS(ctx); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("JWKS: %+v %v", jwks, err)
	}
	if stats, err := h.client.Stats(ctx); err != nil || stats.Counts.Users != 2 {
		t.Fatalf("Stats: %+v %v", stats, err)
	}
	if metrics, err := h.client.Metrics(ctx); err != nil || !strings.Contains(metrics, "komisar_users") {
		t.Fatalf("Metrics: %q %v", metrics, err)
	}
	if invites, err := h.client.ListInvites(ctx, PageOptions{Status: "active", Order: "asc"}); err != nil || len(invites.Invites) != 1 {
		t.Fatalf("ListInvites: %+v %v", invites, err)
	}
	if invite, err := h.client.CreateInvite(ctx, InviteCreateRequest{Label: "launch", ExpiresInSeconds: 60}); err != nil || invite.InviteToken != "pki_test" {
		t.Fatalf("CreateInvite: %+v %v", invite, err)
	}
	if err := h.client.RevokeInvite(ctx, "invite-1"); err != nil {
		t.Fatalf("RevokeInvite: %v", err)
	}
	if audit, err := h.client.ListAudit(ctx, AuditListOptions{Limit: 10, Action: "role.created", Actor: "rp:default", Target: "role:admin", From: 1, To: 2, HasFrom: true, HasTo: true, Order: "asc"}); err != nil || len(audit.Events) != 1 {
		t.Fatalf("ListAudit: %+v %v", audit, err)
	}
	var auditReq recordedRequest
	for _, req := range h.requests {
		if req.path == "/v1/audit" {
			auditReq = req
		}
	}
	for key, want := range map[string]string{"limit": "10", "action": "role.created", "actor": "rp:default", "target": "role:admin", "from": "1", "to": "2", "order": "asc"} {
		if got := auditReq.query.Get(key); got != want {
			t.Errorf("audit query %s = %q, want %q", key, got, want)
		}
	}
}

func TestGetUserAndStartEmailVerificationEndpoints(t *testing.T) {
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/sub-1":
			writeJSON(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": false,
				"status": "active", "createdAt": 42, "hasPassword": true, "passkeyCount": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/email/verify/start":
			writeJSON(t, w, 202, map[string]any{"ok": true})
		default:
			writeJSON(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	user, err := h.client.GetUser(ctx, "sub-1")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if user.Sub != "sub-1" || user.Username == nil || *user.Username != "alice" || !user.HasPassword || user.PasskeyCount != 2 {
		t.Fatalf("unexpected user: %+v", user)
	}
	if got := h.requests[0].authorization; got != "Bearer op-token" {
		t.Fatalf("GetUser auth = %q, want operator bearer", got)
	}
	err = h.client.StartEmailVerification(ctx, EmailVerifyStartRequest{Sub: "sub-1", Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("StartEmailVerification: %v", err)
	}
	req := h.requests[1]
	if req.method != http.MethodPost || req.path != "/v1/inline/email/verify/start" {
		t.Fatalf("unexpected request: %s %s", req.method, req.path)
	}
	if !strings.HasPrefix(req.authorization, "Basic ") {
		t.Fatalf("verify/start auth = %q, want Basic RP credentials", req.authorization)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(req.body), &body); err != nil {
		t.Fatalf("verify/start body json: %v", err)
	}
	if body["sub"] != "sub-1" || body["email"] != "alice@example.com" {
		t.Fatalf("unexpected verify/start body: %v", body)
	}
}

func TestAccountSelfServiceEndpointsUseBearerIdToken(t *testing.T) {
	idToken := "id.token.jwt"
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inline/account/credentials":
			writeJSON(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": true,
				"hasPassword": false,
				"credentials": []map[string]any{{"credentialId": "cred-1", "createdAt": 1}},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account/credentials/cred-1":
			writeJSON(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 2})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/account/recovery-codes/rotate":
			writeJSON(t, w, 200, map[string]any{"recoveryCodes": []string{"pkr_a", "pkr_b"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account":
			writeJSON(t, w, 200, map[string]any{"ok": true, "erased": true})
		default:
			writeJSON(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	}, "id", "secret", "op-token")
	ctx := context.Background()
	account, err := h.client.AccountCredentials(ctx, idToken)
	if err != nil {
		t.Fatalf("AccountCredentials: %v", err)
	}
	if account.Sub != "sub-1" || !account.EmailVerified || len(account.Credentials) != 1 {
		t.Fatalf("unexpected account: %+v", account)
	}
	revoked, err := h.client.RevokeOwnCredential(ctx, idToken, "cred-1")
	if err != nil || !revoked.OK || revoked.RemainingCredentials != 2 {
		t.Fatalf("RevokeOwnCredential: %+v %v", revoked, err)
	}
	rotation, err := h.client.RotateRecoveryCodes(ctx, idToken)
	if err != nil || len(rotation.RecoveryCodes) != 2 {
		t.Fatalf("RotateRecoveryCodes: %+v %v", rotation, err)
	}
	if err := h.client.DeleteOwnAccount(ctx, idToken); err != nil {
		t.Fatalf("DeleteOwnAccount: %v", err)
	}
	want := []string{
		"GET /v1/inline/account/credentials",
		"DELETE /v1/inline/account/credentials/cred-1",
		"POST /v1/inline/account/recovery-codes/rotate",
		"DELETE /v1/inline/account",
	}
	for i, req := range h.requests {
		if got := req.method + " " + req.path; got != want[i] {
			t.Fatalf("request %d = %s, want %s", i, got, want[i])
		}
		// The self-service surface must carry the user id_token and never the
		// RP client credentials or the operator token.
		if req.authorization != "Bearer "+idToken {
			t.Fatalf("request %d auth = %q, want bearer id_token", i, req.authorization)
		}
	}
}

func TestAccountErrorsRedactIdToken(t *testing.T) {
	idToken := "sensitive.id.token"
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, 403, map[string]any{"error": map[string]string{"code": "reauth_required", "message": "echo " + idToken}})
	}, "id", "secret", "op-token")
	_, err := h.client.AccountCredentials(context.Background(), idToken)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), idToken) {
		t.Fatalf("error leaks id_token: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "reauth_required") {
		t.Fatalf("error lost server code: %q", err.Error())
	}
}

func TestAPIErrorsRedactClientAndUserPasswords(t *testing.T) {
	secret := "p%a ss:cret&=+"
	password := "user pass:word"
	token := "operator-t0k3n"
	basic := basicAuthorization("client", secret)
	basicSecret := base64.StdEncoding.EncodeToString([]byte(secret))
	h := newHarness(t, func(w http.ResponseWriter, r *http.Request) {
		message := fmt.Sprintf("echo %s %s %s %s %s %s", secret, encodeURIComponent(secret), basicSecret, basic, password, token)
		writeJSON(t, w, 500, map[string]any{"error": map[string]string{"code": "upstream_echo", "message": message}})
	}, "client", secret, token)
	_, err := h.client.SetPassword(context.Background(), PasswordSetRequest{Sub: "sub", Password: password})
	if err == nil {
		t.Fatal("expected error")
	}
	text := err.Error()
	for _, leaked := range []string{secret, encodeURIComponent(secret), basicSecret, basic, password, token} {
		if strings.Contains(text, leaked) {
			t.Errorf("error leaks %q in %q", leaked, text)
		}
	}
	if !strings.Contains(text, "upstream_echo") {
		t.Fatalf("error lost server code: %q", text)
	}
}
