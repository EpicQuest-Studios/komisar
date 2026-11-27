package ui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
	"github.com/charmbracelet/x/ansi"
)

func strptr(value string) *string { return &value }

type fakeAPI struct {
	users       client.UserList
	user        client.User
	roles       client.RoleList
	groups      client.GroupList
	invites     client.InviteList
	audit       client.AuditList
	credentials client.CredentialList
	userRoles   client.UserRoles
	userGroups  client.UserGroups
	calls       []string
	lastUsers   client.PageOptions
	passwords   []string
	verifyReqs  []client.EmailVerifyStartRequest
}

func (f *fakeAPI) record(call string) { f.calls = append(f.calls, call) }

func (f *fakeAPI) Health(context.Context) (client.Health, error) {
	f.record("health")
	return client.Health{Status: "ok", Service: "komisar-api", Version: "test"}, nil
}
func (f *fakeAPI) Ready(context.Context) (client.Readiness, error) {
	f.record("ready")
	return client.Readiness{Status: "ok", DB: "up", StatusCode: 200}, nil
}
func (f *fakeAPI) Discovery(context.Context) (client.Discovery, error) {
	f.record("discovery")
	return client.Discovery{Issuer: "issuer", RegistrationMode: "invite", RPIDMode: "origin"}, nil
}
func (f *fakeAPI) JWKS(context.Context) (client.JWKS, error) {
	f.record("jwks")
	return client.JWKS{Keys: []client.JWK{{"kid": "kid", "alg": "ES256"}}}, nil
}
func (f *fakeAPI) Stats(context.Context) (client.StatsResponse, error) {
	f.record("stats")
	return client.StatsResponse{Counts: client.TableCounts{Users: 2, Credentials: 3, AuditEvents: 4, ActiveJWKSKeys: 1}}, nil
}
func (f *fakeAPI) Metrics(context.Context) (string, error) {
	f.record("metrics")
	return "komisar_users 2\n", nil
}
func (f *fakeAPI) ListUsers(_ context.Context, opts client.PageOptions) (client.UserList, error) {
	f.record("users:list")
	f.lastUsers = opts
	return f.users, nil
}
func (f *fakeAPI) ResolveUser(_ context.Context, identifier string) (client.UserResolve, error) {
	f.record("users:resolve:" + identifier)
	return client.UserResolve{Sub: "sub-1"}, nil
}
func (f *fakeAPI) GetUser(_ context.Context, sub string) (client.User, error) {
	f.record("users:get:" + sub)
	if f.user.Sub != "" {
		return f.user, nil
	}
	return client.User{Sub: sub, Status: "active"}, nil
}
func (f *fakeAPI) ListCredentials(_ context.Context, sub string) (client.CredentialList, error) {
	f.record("credentials:list:" + sub)
	return f.credentials, nil
}
func (f *fakeAPI) RevokeCredential(_ context.Context, sub, credentialID string) (client.CredentialRevokeResponse, error) {
	f.record("credentials:revoke:" + sub + ":" + credentialID)
	return client.CredentialRevokeResponse{OK: true, RemainingCredentials: 1}, nil
}
func (f *fakeAPI) SetPassword(_ context.Context, req client.PasswordSetRequest) (client.PasswordSetResponse, error) {
	f.record("password:set:" + req.Sub)
	f.passwords = append(f.passwords, req.Password)
	return client.PasswordSetResponse{OK: true, Sub: req.Sub, PasswordSet: true}, nil
}
func (f *fakeAPI) StartEmailVerification(_ context.Context, req client.EmailVerifyStartRequest) error {
	f.record("users:verify-email:" + req.Sub + ":" + req.Email)
	f.verifyReqs = append(f.verifyReqs, req)
	return nil
}
func (f *fakeAPI) EraseUser(_ context.Context, sub string) error {
	f.record("users:erase:" + sub)
	return nil
}
func (f *fakeAPI) AccountCredentials(_ context.Context, idToken string) (client.AccountCredentials, error) {
	f.record("account:credentials")
	return client.AccountCredentials{Sub: "sub-1", Credentials: f.credentials.Credentials}, nil
}
func (f *fakeAPI) RevokeOwnCredential(_ context.Context, idToken, credentialID string) (client.CredentialRevokeResponse, error) {
	f.record("account:revoke:" + credentialID)
	return client.CredentialRevokeResponse{OK: true, RemainingCredentials: 1}, nil
}
func (f *fakeAPI) RotateRecoveryCodes(_ context.Context, idToken string) (client.RecoveryCodeRotation, error) {
	f.record("account:rotate-recovery-codes")
	return client.RecoveryCodeRotation{RecoveryCodes: []string{"pkr_one", "pkr_two"}}, nil
}
func (f *fakeAPI) DeleteOwnAccount(_ context.Context, idToken string) error {
	f.record("account:delete")
	return nil
}
func (f *fakeAPI) ListRoles(context.Context, client.PageOptions) (client.RoleList, error) {
	f.record("roles:list")
	return f.roles, nil
}
func (f *fakeAPI) CreateRole(_ context.Context, name, description string) (client.Role, error) {
	f.record("roles:create:" + name)
	return client.Role{Name: name}, nil
}
func (f *fakeAPI) DeleteRole(_ context.Context, name string) error {
	f.record("roles:delete:" + name)
	return nil
}
func (f *fakeAPI) ListGroups(context.Context, client.PageOptions) (client.GroupList, error) {
	f.record("groups:list")
	return f.groups, nil
}
func (f *fakeAPI) CreateGroup(_ context.Context, name, description string) (client.Group, error) {
	f.record("groups:create:" + name)
	return client.Group{Name: name}, nil
}
func (f *fakeAPI) DeleteGroup(_ context.Context, name string) error {
	f.record("groups:delete:" + name)
	return nil
}
func (f *fakeAPI) ListGroupRoles(_ context.Context, group string) (client.GroupRoles, error) {
	f.record("groups:roles:" + group)
	return client.GroupRoles{Group: group, Roles: []string{"admin"}}, nil
}
func (f *fakeAPI) AssignGroupRole(_ context.Context, group, role string) error {
	f.record("groups:attach:" + group + ":" + role)
	return nil
}
func (f *fakeAPI) RemoveGroupRole(_ context.Context, group, role string) error {
	f.record("groups:detach:" + group + ":" + role)
	return nil
}
func (f *fakeAPI) GetUserRoles(_ context.Context, sub string) (client.UserRoles, error) {
	f.record("users:roles:" + sub)
	return f.userRoles, nil
}
func (f *fakeAPI) AssignUserRole(_ context.Context, sub, role string) error {
	f.record("users:assign-role:" + sub + ":" + role)
	return nil
}
func (f *fakeAPI) RevokeUserRole(_ context.Context, sub, role string) error {
	f.record("users:revoke-role:" + sub + ":" + role)
	return nil
}
func (f *fakeAPI) GetUserGroups(_ context.Context, sub string) (client.UserGroups, error) {
	f.record("users:groups:" + sub)
	return f.userGroups, nil
}
func (f *fakeAPI) AddUserGroup(_ context.Context, sub, group string) error {
	f.record("users:add-group:" + sub + ":" + group)
	return nil
}
func (f *fakeAPI) RemoveUserGroup(_ context.Context, sub, group string) error {
	f.record("users:remove-group:" + sub + ":" + group)
	return nil
}
func (f *fakeAPI) ListInvites(context.Context, client.PageOptions) (client.InviteList, error) {
	f.record("invites:list")
	return f.invites, nil
}
func (f *fakeAPI) CreateInvite(_ context.Context, req client.InviteCreateRequest) (client.InviteCreateResponse, error) {
	f.record("invites:create:" + req.Label)
	return client.InviteCreateResponse{InviteID: "invite-1", InviteToken: "pki_test_once", ExpiresAt: 2}, nil
}
func (f *fakeAPI) RevokeInvite(_ context.Context, inviteID string) error {
	f.record("invites:revoke:" + inviteID)
	return nil
}
func (f *fakeAPI) ListAudit(context.Context, client.AuditListOptions) (client.AuditList, error) {
	f.record("audit:list")
	return f.audit, nil
}

func mkKey(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter})
	case "esc":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape})
	case "tab":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyTab})
	case "backspace":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyBackspace})
	case "up":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyUp})
	case "down":
		return tea.KeyPressMsg(tea.Key{Code: tea.KeyDown})
	}
	return tea.KeyPressMsg(tea.Key{Text: s, Code: rune(s[0])})
}

func newTestModel(api *fakeAPI) Model {
	cfg := config.Resolved{
		ProfileName:   "test",
		URL:           "http://komisar.test",
		ClientID:      "default",
		ClientSecret:  "super-secret-do-not-render",
		OperatorToken: "super-token-do-not-render",
		Theme:         "dark",
		DefaultLimit:  50,
	}
	file := config.NewFile()
	file.ActiveProfile = "test"
	file.Profiles["test"] = config.Profile{URL: cfg.URL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, OperatorToken: cfg.OperatorToken}
	m := New(api, cfg, file, "/tmp/config.json", nil, func(string) string { return "" })
	m.width = 100
	m.height = 30
	return m
}

func update(t *testing.T, m Model, msg tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	model, ok := next.(Model)
	if !ok {
		t.Fatalf("Update returned %T", next)
	}
	return model, cmd
}

func TestTabSwitchingAndInitialPageLoad(t *testing.T) {
	api := &fakeAPI{users: client.UserList{Users: []client.User{{Sub: "sub-1", Status: "active", PasskeyCount: 2}}, NextCursor: strptr("next")}}
	m := newTestModel(api)
	m, cmd := update(t, m, mkKey("2"))
	if m.view != viewUsers {
		t.Fatalf("view = %v, want users", m.view)
	}
	if cmd == nil || !m.browser(viewUsers).loading {
		t.Fatal("switching to users did not start initial load")
	}
	msg := cmd()
	m, _ = update(t, m, msg)
	b := m.browser(viewUsers)
	if b.loading || !b.loaded || len(b.rows) != 1 || b.rows[0].cells[0] != "sub-1" {
		t.Fatalf("unexpected users browser: %+v", b)
	}
	if api.lastUsers.Limit != 50 || api.lastUsers.Sort != "created_at" || api.lastUsers.Order != "desc" {
		t.Fatalf("unexpected list options: %+v", api.lastUsers)
	}
	m, _ = update(t, m, mkKey("tab"))
	if m.view != viewRoles {
		t.Fatalf("tab view = %v, want roles", m.view)
	}
	m, _ = update(t, m, mkKey("1"))
	if m.view != viewOverview {
		t.Fatalf("key 1 view = %v, want overview", m.view)
	}
}

func TestCursorNavigationMutatesModel(t *testing.T) {
	api := &fakeAPI{}
	m := newTestModel(api)
	m.view = viewUsers
	m.browser(viewUsers).loaded = true
	m.browser(viewUsers).rows = []tableRow{
		{cells: []string{"one"}}, {cells: []string{"two"}}, {cells: []string{"three"}},
	}
	m, _ = update(t, m, mkKey("j"))
	if got := m.browser(viewUsers).cursor; got != 1 {
		t.Fatalf("cursor after j = %d, want 1", got)
	}
	m, _ = update(t, m, mkKey("k"))
	if got := m.browser(viewUsers).cursor; got != 0 {
		t.Fatalf("cursor after k = %d, want 0", got)
	}
	m, _ = update(t, m, mkKey("G"))
	if got := m.browser(viewUsers).cursor; got != 2 {
		t.Fatalf("cursor after G = %d, want 2", got)
	}
}

func TestFilterAndSortCaptureKeysAndResetPagination(t *testing.T) {
	api := &fakeAPI{}
	m := newTestModel(api)
	m.view = viewUsers
	m.browser(viewUsers).loaded = true
	m.browser(viewUsers).rows = []tableRow{{cells: []string{"sub-1"}}}
	m.browser(viewUsers).cursorHistory = []string{"prior"}
	m, _ = update(t, m, mkKey("/"))
	if !m.browser(viewUsers).filtering {
		t.Fatal("filter mode not entered")
	}
	m, _ = update(t, m, mkKey("q"))
	if got := m.browser(viewUsers).filterDraft; got != "q" {
		t.Fatalf("q did not reach filter draft: %q", got)
	}
	m, cmd := update(t, m, mkKey("enter"))
	b := m.browser(viewUsers)
	if b.filtering || b.filterText != "q" || len(b.cursorHistory) != 0 || !b.loading || cmd == nil {
		t.Fatalf("filter apply mismatch: %+v cmd nil=%t", b, cmd == nil)
	}
	m, cmd = update(t, m, mkKey("s"))
	b = m.browser(viewUsers)
	if b.sortIndex != 1 || cmd == nil {
		t.Fatalf("sort did not cycle and reload: %+v", b)
	}
	m, _ = update(t, m, mkKey("o"))
	b = m.browser(viewUsers)
	if !b.orderAsc {
		t.Fatal("order toggle did not switch to ascending")
	}
}

func TestPaginationNextAndPreviousCursors(t *testing.T) {
	api := &fakeAPI{users: client.UserList{Users: []client.User{{Sub: "sub-1"}}, NextCursor: strptr("cursor-2")}}
	m := newTestModel(api)
	m.view = viewUsers
	m, _ = update(t, m, pageLoadedMsg{view: viewUsers, users: api.users})
	m, cmd := update(t, m, mkKey("n"))
	b := m.browser(viewUsers)
	if cmd == nil || len(b.cursorHistory) != 1 || b.cursorHistory[0] != "" || !b.loading {
		t.Fatalf("next page did not start: %+v", b)
	}
	msg := cmd()
	if api.lastUsers.Cursor != "cursor-2" {
		t.Fatalf("next cursor not sent: %+v", api.lastUsers)
	}
	m, _ = update(t, m, msg)
	b = m.browser(viewUsers)
	if b.pageCursor != "cursor-2" {
		t.Fatalf("page cursor = %q", b.pageCursor)
	}
	m, cmd = update(t, m, mkKey("b"))
	b = m.browser(viewUsers)
	if cmd == nil || len(b.cursorHistory) != 0 {
		t.Fatalf("previous page did not pop history: %+v", b)
	}
}

func TestRolesCreateInputAndDeleteConfirmation(t *testing.T) {
	api := &fakeAPI{roles: client.RoleList{Roles: []client.Role{{Name: "admin"}}}}
	m := newTestModel(api)
	m.view = viewRoles
	m, _ = update(t, m, pageLoadedMsg{view: viewRoles, roles: api.roles})
	m, _ = update(t, m, mkKey("c"))
	if m.modal != modalInput || m.input.purpose != inputCreateRole {
		t.Fatalf("create input not opened: %+v", m.input)
	}
	m.input.fields[0].value = "editor"
	m.input.fields[1].value = "Editors"
	m.input.focus = 1
	m, cmd := update(t, m, mkKey("enter"))
	if cmd == nil || m.modal != modalNone {
		t.Fatalf("create submit mismatch modal=%v cmd nil=%t", m.modal, cmd == nil)
	}
	op := cmd().(opDoneMsg)
	if op.err != nil || !contains(api.calls, "roles:create:editor") {
		t.Fatalf("create op mismatch: %+v calls=%v", op, api.calls)
	}

	m, _ = update(t, m, mkKey("d"))
	if m.modal != modalConfirm || m.confirm.kind != confirmDeleteRole {
		t.Fatalf("delete confirm not opened: %+v", m.confirm)
	}
	m, cmd = update(t, m, mkKey("enter"))
	if cmd == nil {
		t.Fatal("delete confirm did not produce command")
	}
	op = cmd().(opDoneMsg)
	if op.err != nil || !contains(api.calls, "roles:delete:admin") {
		t.Fatalf("delete op mismatch: %+v calls=%v", op, api.calls)
	}
}

func TestUserInspectorLoadsDetailsAndMasksPasswordInput(t *testing.T) {
	api := &fakeAPI{
		users:       client.UserList{Users: []client.User{{Sub: "sub-1", Status: "active", HasPassword: false}}},
		credentials: client.CredentialList{Credentials: []client.Credential{{CredentialID: "cred-1", CreatedAt: 1}}},
		userRoles:   client.UserRoles{Sub: "sub-1", Roles: []string{"admin"}, DirectRoles: []string{"admin"}},
		userGroups:  client.UserGroups{Sub: "sub-1", Groups: []string{"eng"}},
	}
	m := newTestModel(api)
	m.view = viewUsers
	m, _ = update(t, m, pageLoadedMsg{view: viewUsers, users: api.users})
	m, cmd := update(t, m, mkKey("enter"))
	if m.modal != modalUserDetail || cmd == nil || m.detail == nil || !m.detail.loading {
		t.Fatalf("inspector did not open/loading: modal=%v detail=%+v", m.modal, m.detail)
	}
	m, _ = update(t, m, cmd())
	if m.detail.loading || len(m.detail.credentials) != 1 || len(m.detail.roles) != 1 || len(m.detail.groups) != 1 {
		t.Fatalf("detail not populated: %+v", m.detail)
	}

	m, _ = update(t, m, mkKey("w"))
	if m.modal != modalInput || m.input.purpose != inputSetPassword {
		t.Fatalf("password input not opened: %+v", m.input)
	}
	m.input.fields[0].value = "alice"
	m.input.fields[1].value = "user-secret-password"
	m.input.focus = 1
	content := ansi.Strip(m.View().Content)
	if strings.Contains(content, "user-secret-password") {
		t.Fatal("password input rendering leaks password")
	}
	m, cmd = update(t, m, mkKey("enter"))
	if m.modal != modalUserDetail || cmd == nil {
		t.Fatalf("password submit mismatch modal=%v cmd nil=%t", m.modal, cmd == nil)
	}
	op := cmd().(opDoneMsg)
	if op.err != nil || len(api.passwords) != 1 || api.passwords[0] != "user-secret-password" {
		t.Fatalf("password op mismatch: %+v passwords=%v", op, api.passwords)
	}

	m, _ = update(t, m, mkKey("d"))
	if m.modal != modalConfirm || m.confirm.kind != confirmRevokeCredential || m.confirm.credentialID != "cred-1" {
		t.Fatalf("revoke credential confirm mismatch: %+v", m.confirm)
	}
}

func TestInviteTokenShownOnceAndThenCleared(t *testing.T) {
	api := &fakeAPI{}
	m := newTestModel(api)
	m.width, m.height = 100, 30
	invite := &client.InviteCreateResponse{InviteID: "invite-1", InviteToken: "pki_test_once", ExpiresAt: 2}
	m, _ = update(t, m, opDoneMsg{message: "invite minted", reloadView: viewInvites, invite: invite})
	if m.modal != modalInviteToken {
		t.Fatalf("invite token modal = %v", m.modal)
	}
	content := ansi.Strip(m.View().Content)
	if !strings.Contains(content, "pki_test_once") {
		t.Fatal("minted invite token was not displayed")
	}
	m, _ = update(t, m, mkKey("x"))
	if m.modal != modalNone || m.inviteToken != nil {
		t.Fatalf("invite token not cleared: modal=%v token=%+v", m.modal, m.inviteToken)
	}
	content = ansi.Strip(m.View().Content)
	if strings.Contains(content, "pki_test_once") {
		t.Fatal("invite token remained rendered after modal close")
	}
}

func TestAuditFilterModalAppliesExactFilters(t *testing.T) {
	api := &fakeAPI{}
	m := newTestModel(api)
	m.view = viewAudit
	m, _ = update(t, m, mkKey("/"))
	if m.modal != modalInput || m.input.purpose != inputAuditFilter {
		t.Fatalf("audit filter input not opened: %+v", m.input)
	}
	m.input.fields[0].value = "role.created"
	m.input.fields[1].value = "rp:default"
	m.input.fields[2].value = "role:admin"
	m.input.focus = 2
	m, cmd := update(t, m, mkKey("enter"))
	b := m.browser(viewAudit)
	if cmd == nil || b.auditAction != "role.created" || b.auditActor != "rp:default" || b.auditTarget != "role:admin" {
		t.Fatalf("audit filters mismatch: %+v", b)
	}
}

func TestAuditEnterOpensDetailModal(t *testing.T) {
	api := &fakeAPI{audit: client.AuditList{Events: []client.AuditEvent{{ID: "audit-1", Action: "role.created", Actor: "rp:default", CreatedAt: 1}}}}
	m := newTestModel(api)
	m.view = viewAudit
	m, _ = update(t, m, pageLoadedMsg{view: viewAudit, audit: api.audit})
	m, _ = update(t, m, mkKey("enter"))
	if m.modal != modalAuditDetail || m.auditDetail == nil || m.auditDetail.ID != "audit-1" {
		t.Fatalf("audit detail mismatch: modal=%v detail=%+v", m.modal, m.auditDetail)
	}
	content := ansi.Strip(m.View().Content)
	if !strings.Contains(content, "role.created") || !strings.Contains(content, "rp:default") {
		t.Fatalf("audit detail missing content: %q", content)
	}
}

func TestProfileSwitcherLoadsSelectedProfile(t *testing.T) {
	api := &fakeAPI{}
	dir := t.TempDir()
	path := dir + "/config.json"
	file := config.NewFile()
	file.ActiveProfile = "one"
	file.Profiles["one"] = config.Profile{URL: "http://one.test", ClientID: "one"}
	file.Profiles["two"] = config.Profile{URL: "http://two.test", ClientID: "two"}
	if err := config.Save(path, file); err != nil {
		t.Fatalf("Save: %v", err)
	}
	cfg := config.Resolved{ProfileName: "one", URL: "http://one.test", ClientID: "one", Theme: "dark", DefaultLimit: 50}
	m := New(api, cfg, file, path, func(resolved config.Resolved) (client.OperatorAPI, error) { return api, nil }, func(string) string { return "" })
	m.width, m.height = 100, 30
	m, _ = update(t, m, mkKey("p"))
	if m.modal != modalProfiles {
		t.Fatal("profile modal not opened")
	}
	m, _ = update(t, m, mkKey("j"))
	m, cmd := update(t, m, mkKey("enter"))
	if cmd == nil {
		t.Fatal("profile selection did not produce command")
	}
	msg := cmd().(profileSwitchedMsg)
	if msg.err != nil {
		t.Fatalf("profile switch command: %v", msg.err)
	}
	m.view = viewUsers
	m, cmd = update(t, m, msg)
	if m.cfg.ProfileName != "two" || m.cfg.URL != "http://two.test" {
		t.Fatalf("profile not switched: %+v", m.cfg)
	}
	if cmd == nil || !m.browser(viewUsers).loading {
		t.Fatal("current view did not reload after profile switch")
	}
	persisted, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if persisted.ActiveProfile != "two" {
		t.Fatalf("active profile not persisted: %q", persisted.ActiveProfile)
	}
}

func TestRenderingNeverContainsClientSecret(t *testing.T) {
	api := &fakeAPI{users: client.UserList{Users: []client.User{{Sub: "sub-1"}}}}
	m := newTestModel(api)
	m.view = viewUsers
	m, _ = update(t, m, pageLoadedMsg{view: viewUsers, users: api.users})
	m, _ = update(t, m, mkKey("p"))
	content := ansi.Strip(m.View().Content)
	if strings.Contains(content, "super-secret-do-not-render") || strings.Contains(content, "super-token-do-not-render") {
		t.Fatal("TUI leaks client secret or operator token")
	}
	if !strings.Contains(content, "Switch profile") || !strings.Contains(content, "test") {
		t.Fatalf("profile modal missing expected content: %q", content)
	}
	m, _ = update(t, m, mkKey("esc"))
	m, _ = update(t, m, mkKey("?"))
	content = ansi.Strip(m.View().Content)
	if !strings.Contains(content, "Secrets are never rendered") {
		t.Fatal("help overlay missing")
	}
}

func TestVerifyEmailFlowAndInspectorGetUser(t *testing.T) {
	api := &fakeAPI{
		users:       client.UserList{Users: []client.User{{Sub: "sub-1", Status: "active", Email: strptr("alice@example.com")}}},
		user:        client.User{Sub: "sub-1", Status: "active", Email: strptr("alice@example.com"), EmailVerified: true, PasskeyCount: 3},
		credentials: client.CredentialList{Credentials: []client.Credential{{CredentialID: "cred-1", CreatedAt: 1}}},
	}
	m := newTestModel(api)
	m.view = viewUsers
	m, _ = update(t, m, pageLoadedMsg{view: viewUsers, users: api.users})

	// Table-level v opens the verify-email input prefilled with the stored email.
	m, _ = update(t, m, mkKey("v"))
	if m.modal != modalInput || m.input.purpose != inputVerifyEmail || m.input.fields[0].value != "alice@example.com" || m.input.context != "sub-1" {
		t.Fatalf("verify input mismatch: %+v", m.input)
	}
	m.input.fields[0].value = "new@example.com"
	m, cmd := update(t, m, mkKey("enter"))
	if cmd == nil || m.modal != modalNone {
		t.Fatalf("verify submit mismatch modal=%v cmd nil=%t", m.modal, cmd == nil)
	}
	op := cmd().(opDoneMsg)
	if op.err != nil || len(api.verifyReqs) != 1 || api.verifyReqs[0].Sub != "sub-1" || api.verifyReqs[0].Email != "new@example.com" {
		t.Fatalf("verify op mismatch: %+v reqs=%v", op, api.verifyReqs)
	}

	// The inspector refreshes the descriptor through GetUser.
	m, cmd = update(t, m, mkKey("enter"))
	if m.modal != modalUserDetail || cmd == nil {
		t.Fatalf("inspector did not open: modal=%v", m.modal)
	}
	m, _ = update(t, m, cmd())
	if !contains(api.calls, "users:get:sub-1") {
		t.Fatalf("inspector did not call GetUser: %v", api.calls)
	}
	if m.detail.user.PasskeyCount != 3 || !m.detail.user.EmailVerified {
		t.Fatalf("inspector did not refresh user descriptor: %+v", m.detail.user)
	}

	// v inside the inspector returns to the inspector on submit/esc.
	m, _ = update(t, m, mkKey("v"))
	if m.modal != modalInput || m.input.purpose != inputVerifyEmail || m.input.returnModal != modalUserDetail {
		t.Fatalf("inspector verify input mismatch: %+v", m.input)
	}
	m, _ = update(t, m, mkKey("esc"))
	if m.modal != modalUserDetail {
		t.Fatalf("esc did not return to inspector: modal=%v", m.modal)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
