// Package ui is the Bubble Tea v2 full-screen operator interface. All network
// and filesystem work runs in tea.Cmds; Update only applies completed results.
package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
)

type viewID int

const (
	viewOverview viewID = iota
	viewUsers
	viewRoles
	viewGroups
	viewInvites
	viewAudit
	viewCount
)

var viewNames = []string{"Overview", "Users", "Roles", "Groups", "Invites", "Audit"}

type modalID int

const (
	modalNone modalID = iota
	modalHelp
	modalProfiles
	modalInput
	modalConfirm
	modalUserDetail
	modalAuditDetail
	modalInviteToken
)

type inputPurpose int

const (
	inputCreateRole inputPurpose = iota
	inputCreateGroup
	inputCreateInvite
	inputSetPassword
	inputAssignUserRole
	inputRevokeUserRole
	inputAddUserGroup
	inputRemoveUserGroup
	inputAttachGroupRole
	inputDetachGroupRole
	inputAuditFilter
	inputVerifyEmail
)

type inputField struct {
	label       string
	value       string
	secret      bool
	required    bool
	placeholder string
}

type inputState struct {
	purpose     inputPurpose
	title       string
	fields      []inputField
	focus       int
	context     string
	returnModal modalID
}

type confirmKind int

const (
	confirmDeleteRole confirmKind = iota
	confirmDeleteGroup
	confirmRevokeInvite
	confirmRevokeCredential
	confirmEraseUser
)

type confirmState struct {
	kind         confirmKind
	title        string
	message      string
	target       string
	userSub      string
	credentialID string
	returnModal  modalID
}

type tableRow struct {
	cells []string
	item  any
}

type browser struct {
	rows          []tableRow
	cursor        int
	offset        int
	filtering     bool
	filterText    string
	filterDraft   string
	sortIndex     int
	orderAsc      bool
	nextCursor    string
	pageCursor    string
	cursorHistory []string
	loaded        bool
	loading       bool
	err           error
	auditAction   string
	auditActor    string
	auditTarget   string
}

type overviewData struct {
	loaded    bool
	loading   bool
	health    client.Health
	readiness client.Readiness
	stats     client.StatsResponse
	discovery client.Discovery
	jwks      client.JWKS
	metrics   string
	errs      []string
}

type userDetail struct {
	user             client.User
	credentials      []client.Credential
	roles            []string
	directRoles      []string
	groups           []string
	credentialCursor int
	loading          bool
	err              error
}

// ClientFactory builds an API client after a profile switch. It must not
// capture or render secrets; implementations normally call client.New.
type ClientFactory func(config.Resolved) (client.OperatorAPI, error)

// Model is the root Bubble Tea model.
type Model struct {
	api           client.OperatorAPI
	cfg           config.Resolved
	configFile    *config.File
	configPath    string
	clientFactory ClientFactory
	getenv        func(string) string

	view     viewID
	browsers [viewCount]browser
	overview overviewData

	modal         modalID
	input         inputState
	confirm       confirmState
	profileCursor int
	detail        *userDetail
	auditDetail   *client.AuditEvent
	inviteToken   *client.InviteCreateResponse
	status        string
	width, height int
	dark          bool
	st            styles
	quitNotice    string
	lastRefresh   time.Time
}

type overviewLoadedMsg struct {
	health    client.Health
	readiness client.Readiness
	stats     client.StatsResponse
	discovery client.Discovery
	jwks      client.JWKS
	metrics   string
	errs      []string
}

type pageLoadedMsg struct {
	view    viewID
	cursor  string
	users   client.UserList
	roles   client.RoleList
	groups  client.GroupList
	invites client.InviteList
	audit   client.AuditList
	err     error
}

type userDetailLoadedMsg struct {
	sub         string
	user        client.User
	credentials []client.Credential
	roles       []string
	directRoles []string
	groups      []string
	err         error
}

type opDoneMsg struct {
	kind       string
	message    string
	reloadView viewID
	detailSub  string
	invite     *client.InviteCreateResponse
	err        error
}

type profileSwitchedMsg struct {
	name     string
	resolved config.Resolved
	api      client.OperatorAPI
	err      error
}

// New constructs the root model. cfg may contain secrets for transport, but
// rendering code never reads or prints ClientSecret.
func New(api client.OperatorAPI, cfg config.Resolved, file *config.File, path string, factory ClientFactory, getenv func(string) string) Model {
	if file == nil {
		file = config.NewFile()
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	dark := cfg.Theme != "light"
	m := Model{
		api:           api,
		cfg:           cfg,
		configFile:    file,
		configPath:    path,
		clientFactory: factory,
		getenv:        getenv,
		view:          viewOverview,
		dark:          dark,
		st:            newStyles(dark),
	}
	for i := range m.browsers {
		m.browsers[i].sortIndex = 0
	}
	m.browsers[viewUsers].orderAsc = false
	m.browsers[viewRoles].orderAsc = true
	m.browsers[viewGroups].orderAsc = true
	m.browsers[viewInvites].orderAsc = false
	m.browsers[viewAudit].orderAsc = false
	return m
}

// QuitNotice is printed by the CLI after the alternate screen exits when a
// fatal startup error occurred.
func (m Model) QuitNotice() string { return m.quitNotice }

func (m Model) Init() tea.Cmd {
	return tea.Batch(tea.RequestBackgroundColor, m.loadOverviewCmd())
}

func sortFields(view viewID) []string {
	switch view {
	case viewUsers:
		return []string{"created_at", "username", "email"}
	case viewRoles, viewGroups:
		return []string{"name", "created_at"}
	case viewInvites:
		return []string{"created_at", "expires_at"}
	}
	return []string{"created_at"}
}

func orderString(asc bool) string {
	if asc {
		return "asc"
	}
	return "desc"
}

func (m *Model) browser(view viewID) *browser { return &m.browsers[int(view)] }

func (m Model) currentBrowser() browser { return m.browsers[int(m.view)] }

func (m Model) selectedRow() *tableRow {
	if m.view == viewOverview {
		return nil
	}
	b := m.currentBrowser()
	if b.cursor < 0 || b.cursor >= len(b.rows) {
		return nil
	}
	return &m.browsers[int(m.view)].rows[b.cursor]
}

func appendErr(errs []string, label string, err error) []string {
	if err == nil {
		return errs
	}
	return append(errs, label+": "+err.Error())
}

func (m Model) loadOverviewCmd() tea.Cmd {
	api := m.api
	return func() tea.Msg {
		var msg overviewLoadedMsg
		var err error
		msg.health, err = api.Health(context.Background())
		msg.errs = appendErr(msg.errs, "health", err)
		msg.readiness, err = api.Ready(context.Background())
		msg.errs = appendErr(msg.errs, "readiness", err)
		msg.stats, err = api.Stats(context.Background())
		msg.errs = appendErr(msg.errs, "stats", err)
		msg.discovery, err = api.Discovery(context.Background())
		msg.errs = appendErr(msg.errs, "discovery", err)
		msg.jwks, err = api.JWKS(context.Background())
		msg.errs = appendErr(msg.errs, "jwks", err)
		msg.metrics, err = api.Metrics(context.Background())
		msg.errs = appendErr(msg.errs, "metrics", err)
		return msg
	}
}

func (m Model) switchProfileCmd(name string) tea.Cmd {
	path := m.configPath
	getenv := m.getenv
	factory := m.clientFactory
	return func() tea.Msg {
		file, err := config.Load(path)
		if err != nil {
			return profileSwitchedMsg{name: name, err: err}
		}
		if _, ok := file.Profiles[name]; !ok {
			return profileSwitchedMsg{name: name, err: fmt.Errorf("profile %q not found", name)}
		}
		file.ActiveProfile = name
		if err := config.Save(path, file); err != nil {
			return profileSwitchedMsg{name: name, err: err}
		}
		resolved, err := config.Resolve(file, config.Flags{}, getenv)
		if err != nil {
			return profileSwitchedMsg{name: name, err: err}
		}
		var api client.OperatorAPI
		if factory != nil {
			api, err = factory(resolved)
			if err != nil {
				return profileSwitchedMsg{name: name, err: err}
			}
		}
		if api == nil {
			api, err = client.New(resolved.URL, resolved.ClientID, resolved.ClientSecret, resolved.OperatorToken)
			if err != nil {
				return profileSwitchedMsg{name: name, err: err}
			}
		}
		return profileSwitchedMsg{name: name, resolved: resolved, api: api}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	return err.Error()
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.dark = msg.IsDark()
		m.st = newStyles(m.dark)
		return m, nil

	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case overviewLoadedMsg:
		m.overview.loading = false
		m.overview.loaded = true
		m.overview.health = msg.health
		m.overview.readiness = msg.readiness
		m.overview.stats = msg.stats
		m.overview.discovery = msg.discovery
		m.overview.jwks = msg.jwks
		m.overview.metrics = msg.metrics
		m.overview.errs = msg.errs
		m.lastRefresh = time.Now()
		if len(msg.errs) > 0 {
			m.status = strings.Join(msg.errs, "; ")
		} else {
			m.status = "overview refreshed"
		}
		return m, nil

	case pageLoadedMsg:
		b := m.browser(msg.view)
		b.loading = false
		b.loaded = true
		b.err = msg.err
		b.pageCursor = msg.cursor
		if msg.err == nil {
			b.rows = rowsFor(msg)
			if b.cursor >= len(b.rows) {
				b.cursor = max(0, len(b.rows)-1)
			}
			m.clampScroll()
			switch msg.view {
			case viewUsers:
				b.nextCursor = stringValue(msg.users.NextCursor)
			case viewRoles:
				b.nextCursor = stringValue(msg.roles.NextCursor)
			case viewGroups:
				b.nextCursor = stringValue(msg.groups.NextCursor)
			case viewInvites:
				b.nextCursor = stringValue(msg.invites.NextCursor)
			case viewAudit:
				b.nextCursor = stringValue(msg.audit.NextCursor)
			}
			m.status = viewNames[int(msg.view)] + " refreshed"
		} else {
			m.status = errorText(msg.err)
		}
		return m, nil

	case userDetailLoadedMsg:
		if m.detail != nil && m.detail.user.Sub == msg.sub {
			m.detail.loading = false
			m.detail.err = msg.err
			if msg.user.Sub != "" {
				m.detail.user = msg.user
			}
			m.detail.credentials = msg.credentials
			m.detail.roles = msg.roles
			m.detail.directRoles = msg.directRoles
			m.detail.groups = msg.groups
			if m.detail.credentialCursor >= len(msg.credentials) {
				m.detail.credentialCursor = max(0, len(msg.credentials)-1)
			}
		}
		return m, nil

	case opDoneMsg:
		if msg.err != nil {
			m.status = errorText(msg.err)
			return m, nil
		}
		m.status = msg.message
		if msg.invite != nil {
			m.inviteToken = msg.invite
			m.modal = modalInviteToken
		}
		cmds := []tea.Cmd{}
		if msg.reloadView == viewOverview {
			m.overview.loading = true
			cmds = append(cmds, m.loadOverviewCmd())
		} else if msg.reloadView > viewOverview && msg.reloadView < viewCount {
			b := m.browser(msg.reloadView)
			b.loading = true
			cmds = append(cmds, m.loadPageCmd(msg.reloadView, currentCursor(b)))
		}
		if msg.detailSub != "" && m.detail != nil && m.detail.user.Sub == msg.detailSub {
			m.detail.loading = true
			cmds = append(cmds, m.loadUserDetailCmd(m.detail.user))
		}
		return m, tea.Batch(cmds...)

	case profileSwitchedMsg:
		if msg.err != nil {
			m.status = errorText(msg.err)
			return m, nil
		}
		m.cfg = msg.resolved
		m.api = msg.api
		m.modal = modalNone
		m.status = "active profile: " + msg.name
		m.overview = overviewData{}
		for i := range m.browsers {
			m.browsers[i] = browser{sortIndex: 0, orderAsc: m.browsers[i].orderAsc}
		}
		if m.view == viewOverview {
			m.overview.loading = true
			return m, m.loadOverviewCmd()
		}
		b := m.browser(m.view)
		b.loading = true
		return m, m.loadPageCmd(m.view, "")

	case tea.KeyPressMsg:
		return m.updateKeys(msg)
	}
	return m, nil
}

func (m Model) View() tea.View {
	var content string
	if m.width < 60 || m.height < 14 {
		content = "terminal too small (need 60×14)"
	} else {
		content = m.render()
	}
	v := tea.NewView(content)
	v.AltScreen = true
	return v
}
