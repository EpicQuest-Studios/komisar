package ui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/charmbracelet/x/ansi"
)

const (
	headerLines = 2
	footerLines = 2
)

func fmtEpoch(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).Local().Format("2006-01-02 15:04")
}

func rowsFor(msg pageLoadedMsg) []tableRow {
	switch msg.view {
	case viewUsers:
		rows := make([]tableRow, 0, len(msg.users.Users))
		for _, user := range msg.users.Users {
			rows = append(rows, tableRow{
				cells: []string{
					user.Sub,
					ptrString(user.Username),
					ptrString(user.Email),
					user.Status,
					strconv.Itoa(user.PasskeyCount),
					boolLabel(user.HasPassword, "yes", "no"),
					fmtEpoch(user.CreatedAt),
				},
				item: user,
			})
		}
		return rows
	case viewRoles:
		rows := make([]tableRow, 0, len(msg.roles.Roles))
		for _, role := range msg.roles.Roles {
			rows = append(rows, tableRow{cells: []string{role.Name, ptrString(role.Description), fmtEpoch(role.CreatedAt)}, item: role})
		}
		return rows
	case viewGroups:
		rows := make([]tableRow, 0, len(msg.groups.Groups))
		for _, group := range msg.groups.Groups {
			rows = append(rows, tableRow{cells: []string{group.Name, ptrString(group.Description), fmtEpoch(group.CreatedAt)}, item: group})
		}
		return rows
	case viewInvites:
		rows := make([]tableRow, 0, len(msg.invites.Invites))
		for _, invite := range msg.invites.Invites {
			rows = append(rows, tableRow{cells: []string{
				invite.InviteID,
				ptrString(invite.Label),
				invite.Status,
				fmtEpoch(invite.CreatedAt),
				fmtEpoch(invite.ExpiresAt),
			}, item: invite})
		}
		return rows
	case viewAudit:
		rows := make([]tableRow, 0, len(msg.audit.Events))
		for _, event := range msg.audit.Events {
			rows = append(rows, tableRow{cells: []string{
				fmtEpoch(event.CreatedAt),
				event.Action,
				event.Actor,
				ptrString(event.Target),
			}, item: event})
		}
		return rows
	}
	return nil
}

func currentCursor(b *browser) string { return b.pageCursor }

func (m Model) loadPageCmd(view viewID, cursor string) tea.Cmd {
	api := m.api
	b := m.browsers[int(view)]
	limit := m.cfg.DefaultLimit
	fields := sortFields(view)
	sort := ""
	if len(fields) > 0 && b.sortIndex < len(fields) {
		sort = fields[b.sortIndex]
	}
	order := orderString(b.orderAsc)
	return func() tea.Msg {
		opts := client.PageOptions{
			Limit:  limit,
			Cursor: cursor,
			Sort:   sort,
			Order:  order,
		}
		msg := pageLoadedMsg{view: view, cursor: cursor}
		var err error
		switch view {
		case viewUsers:
			opts.Q = b.filterText
			msg.users, err = api.ListUsers(context.Background(), opts)
		case viewRoles:
			opts.Q = b.filterText
			msg.roles, err = api.ListRoles(context.Background(), opts)
		case viewGroups:
			opts.Q = b.filterText
			msg.groups, err = api.ListGroups(context.Background(), opts)
		case viewInvites:
			opts.Status = b.filterText
			msg.invites, err = api.ListInvites(context.Background(), opts)
		case viewAudit:
			msg.audit, err = api.ListAudit(context.Background(), client.AuditListOptions{
				Limit:  limit,
				Cursor: cursor,
				Order:  order,
				Action: b.auditAction,
				Actor:  b.auditActor,
				Target: b.auditTarget,
			})
		}
		msg.err = err
		return msg
	}
}

func (m Model) loadUserDetailCmd(user client.User) tea.Cmd {
	api := m.api
	return func() tea.Msg {
		msg := userDetailLoadedMsg{sub: user.Sub}
		var err error
		msg.user, err = api.GetUser(context.Background(), user.Sub)
		if err != nil {
			msg.err = err
			return msg
		}
		var credentials client.CredentialList
		credentials, err = api.ListCredentials(context.Background(), user.Sub)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.credentials = credentials.Credentials
		var roles client.UserRoles
		roles, err = api.GetUserRoles(context.Background(), user.Sub)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.roles = roles.Roles
		msg.directRoles = roles.DirectRoles
		var groups client.UserGroups
		groups, err = api.GetUserGroups(context.Background(), user.Sub)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.groups = groups.Groups
		return msg
	}
}

func (m Model) switchView(view viewID) (tea.Model, tea.Cmd) {
	m.view = view
	if view == viewOverview {
		if !m.overview.loaded && !m.overview.loading {
			m.overview.loading = true
			return m, m.loadOverviewCmd()
		}
		return m, nil
	}
	b := m.browser(view)
	if !b.loaded && !b.loading {
		b.loading = true
		return m, m.loadPageCmd(view, "")
	}
	return m, nil
}

func (m Model) refreshCurrent() (tea.Model, tea.Cmd) {
	m.status = "refreshing…"
	if m.view == viewOverview {
		m.overview.loading = true
		return m, m.loadOverviewCmd()
	}
	b := m.browser(m.view)
	b.loading = true
	return m, m.loadPageCmd(m.view, b.pageCursor)
}

func (m Model) resetPagingAndLoad() (tea.Model, tea.Cmd) {
	b := m.browser(m.view)
	b.cursorHistory = nil
	b.pageCursor = ""
	b.nextCursor = ""
	b.cursor, b.offset = 0, 0
	b.loading = true
	return m, m.loadPageCmd(m.view, "")
}

func (m *Model) moveCursor(delta int) {
	b := m.browser(m.view)
	b.cursor += delta
	if b.cursor < 0 {
		b.cursor = 0
	}
	if b.cursor >= len(b.rows) {
		b.cursor = max(0, len(b.rows)-1)
	}
	m.clampScroll()
}

func (m Model) listHeight() int {
	h := m.height - headerLines - footerLines
	if m.currentBrowser().filtering {
		h--
	}
	return max(1, h)
}

func (m *Model) clampScroll() {
	if m.view == viewOverview {
		return
	}
	b := m.browser(m.view)
	lh := m.listHeight()
	if b.cursor < b.offset {
		b.offset = b.cursor
	}
	if b.cursor >= b.offset+lh {
		b.offset = b.cursor - lh + 1
	}
	if b.offset < 0 {
		b.offset = 0
	}
}

func (m Model) updateKeys(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.modal != modalNone {
		return m.updateModal(msg)
	}
	b := m.browser(m.view)
	if m.view != viewOverview && b.filtering {
		return m.updateFilter(msg)
	}

	key := msg.String()
	switch key {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "?":
		m.modal = modalHelp
		return m, nil
	case "p":
		if len(m.configFile.Profiles) == 0 {
			m.status = "no profiles; run komisarctl config init"
			return m, nil
		}
		m.modal = modalProfiles
		m.profileCursor = 0
		names := m.configFile.ProfileNames()
		for i, name := range names {
			if name == m.cfg.ProfileName {
				m.profileCursor = i
				break
			}
		}
		return m, nil
	case "r":
		return m.refreshCurrent()
	case "tab":
		return m.switchView((m.view + 1) % viewCount)
	case "shift+tab":
		return m.switchView((m.view + viewCount - 1) % viewCount)
	case "1", "2", "3", "4", "5", "6":
		return m.switchView(viewID(key[0] - '1'))
	}

	if m.view == viewOverview {
		return m, nil
	}

	switch key {
	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case "ctrl+u", "pgup":
		m.moveCursor(-m.listHeight())
	case "ctrl+d", "pgdown", "space":
		m.moveCursor(m.listHeight())
	case "g", "home":
		b := m.browser(m.view)
		b.cursor = 0
		m.clampScroll()
	case "G", "end":
		b := m.browser(m.view)
		b.cursor = max(0, len(b.rows)-1)
		m.clampScroll()
	case "n":
		b := m.browser(m.view)
		if b.nextCursor == "" || b.loading {
			m.status = "no next page"
			return m, nil
		}
		b.cursorHistory = append(b.cursorHistory, b.pageCursor)
		cursor := b.nextCursor
		b.loading = true
		b.cursor, b.offset = 0, 0
		return m, m.loadPageCmd(m.view, cursor)
	case "b":
		b := m.browser(m.view)
		if len(b.cursorHistory) == 0 || b.loading {
			m.status = "no previous page"
			return m, nil
		}
		cursor := b.cursorHistory[len(b.cursorHistory)-1]
		b.cursorHistory = b.cursorHistory[:len(b.cursorHistory)-1]
		b.loading = true
		b.cursor, b.offset = 0, 0
		return m, m.loadPageCmd(m.view, cursor)
	case "/":
		if m.view == viewAudit {
			b := m.browser(m.view)
			m.input = inputState{
				purpose: inputAuditFilter,
				title:   "Audit filters (empty fields are ignored)",
				fields: []inputField{
					{label: "action", value: b.auditAction},
					{label: "actor", value: b.auditActor},
					{label: "target", value: b.auditTarget},
				},
			}
			m.modal = modalInput
			return m, nil
		}
		b := m.browser(m.view)
		b.filtering = true
		b.filterDraft = b.filterText
		return m, nil
	case "esc":
		b := m.browser(m.view)
		if b.filterText != "" || b.auditAction != "" || b.auditActor != "" || b.auditTarget != "" {
			b.filterText = ""
			b.auditAction, b.auditActor, b.auditTarget = "", "", ""
			return m.resetPagingAndLoad()
		}
	case "s":
		b := m.browser(m.view)
		fields := sortFields(m.view)
		if len(fields) > 1 {
			b.sortIndex = (b.sortIndex + 1) % len(fields)
			return m.resetPagingAndLoad()
		}
	case "o":
		b := m.browser(m.view)
		b.orderAsc = !b.orderAsc
		return m.resetPagingAndLoad()
	case "enter":
		row := m.selectedRow()
		if row == nil {
			return m, nil
		}
		switch m.view {
		case viewUsers:
			user, ok := row.item.(client.User)
			if !ok {
				return m, nil
			}
			m.detail = &userDetail{user: user, loading: true}
			m.modal = modalUserDetail
			return m, m.loadUserDetailCmd(user)
		case viewAudit:
			event, ok := row.item.(client.AuditEvent)
			if !ok {
				return m, nil
			}
			copyEvent := event
			m.auditDetail = &copyEvent
			m.modal = modalAuditDetail
			return m, nil
		}
	case "c":
		return m.openCreateInput()
	case "v":
		if m.view == viewUsers {
			row := m.selectedRow()
			if row == nil {
				return m, nil
			}
			user, ok := row.item.(client.User)
			if !ok {
				return m, nil
			}
			return m.openVerifyEmailInput(user, modalNone)
		}
	case "d":
		return m.openDeleteConfirm()
	case "a":
		if m.view == viewGroups {
			return m.openGroupRoleInput(inputAttachGroupRole)
		}
	case "x":
		if m.view == viewGroups {
			return m.openGroupRoleInput(inputDetachGroupRole)
		}
	}
	return m, nil
}

func (m Model) updateFilter(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	b := m.browser(m.view)
	switch msg.String() {
	case "enter":
		b.filtering = false
		if b.filterDraft != b.filterText {
			b.filterText = strings.TrimSpace(b.filterDraft)
			return m.resetPagingAndLoad()
		}
		return m, nil
	case "esc":
		b.filtering = false
		return m, nil
	case "backspace":
		if len(b.filterDraft) > 0 {
			runes := []rune(b.filterDraft)
			b.filterDraft = string(runes[:len(runes)-1])
		}
		return m, nil
	case "ctrl+u":
		b.filterDraft = ""
		return m, nil
	case "ctrl+c":
		return m, tea.Quit
	}
	if text := msg.Key().Text; text != "" {
		b.filterDraft += text
	}
	return m, nil
}

// ---------- rendering ----------

func (m Model) render() string {
	lines := make([]string, 0, m.height)
	lines = append(lines, m.headerLine())
	lines = append(lines, m.tabsLine())
	if m.view == viewOverview {
		lines = append(lines, m.overviewLines(m.height-headerLines-footerLines)...)
	} else {
		lines = append(lines, m.tableLines(m.listHeight())...)
		if m.currentBrowser().filtering {
			lines = append(lines, m.filterLine())
		}
	}
	lines = append(lines, m.statusLine())
	lines = append(lines, m.hintLine())
	for len(lines) < m.height {
		lines = append(lines, "")
	}
	if len(lines) > m.height {
		lines = lines[:m.height]
	}
	body := strings.Join(lines, "\n")
	if m.modal != modalNone {
		body = m.overlayModal(body)
	}
	return body
}

func (m Model) headerLine() string {
	profile := m.cfg.ProfileName
	if profile == "" {
		profile = "default"
	}
	left := m.st.header.Render(" komisarctl ")
	left += m.st.headerKey.Render(" " + safe(profile) + " ")
	right := m.st.header.Render(truncMid(m.cfg.URL, max(10, m.width/2)) + " ")
	gap := m.width - ansi.StringWidth(left) - ansi.StringWidth(right)
	if gap < 1 {
		gap = 1
	}
	return padRight(left+m.st.header.Render(strings.Repeat(" ", gap))+right, m.width)
}

func (m Model) tabsLine() string {
	var b strings.Builder
	for i, name := range viewNames {
		label := fmt.Sprintf(" %d %s ", i+1, name)
		if viewID(i) == m.view {
			b.WriteString(m.st.activeTab.Render(label))
		} else {
			b.WriteString(m.st.tab.Render(label))
		}
		if i+1 < len(viewNames) {
			b.WriteString(m.st.header.Render(""))
		}
	}
	return padRight(b.String(), m.width)
}

func (m Model) overviewLines(height int) []string {
	if m.overview.loading && !m.overview.loaded {
		return []string{"", "  loading tenant overview…"}
	}
	o := m.overview
	lines := []string{""}
	healthStyle := m.st.ok
	if o.health.Status != "ok" {
		healthStyle = m.st.errText
	}
	readyStyle := m.st.ok
	if o.readiness.Status != "ok" {
		readyStyle = m.st.warn
	}
	lines = append(lines,
		"  "+m.st.modalTitle.Render("Tenant health"),
		fmt.Sprintf("  %-12s %s", "health", healthStyle.Render(valueOrDash(o.health.Status))),
		fmt.Sprintf("  %-12s %s", "readiness", readyStyle.Render(valueOrDash(o.readiness.Status)+" db:"+valueOrDash(o.readiness.DB))),
		fmt.Sprintf("  %-12s %s", "service", safe(o.health.Service)+" "+safe(o.health.Version)),
		"",
		"  "+m.st.modalTitle.Render("Inventory"),
		fmt.Sprintf("  users:%d  credentials:%d  audit:%d  active_jwks:%d", o.stats.Counts.Users, o.stats.Counts.Credentials, o.stats.Counts.AuditEvents, o.stats.Counts.ActiveJWKSKeys),
		fmt.Sprintf("  auth_requests_24h:%d  assertions_24h:%d  pending_email:%d", o.stats.Counts.AuthRequests24h, o.stats.Counts.Assertions24h, o.stats.Counts.EmailVerificationsPending),
		"",
		"  "+m.st.modalTitle.Render("Discovery"),
		"  issuer: "+safe(o.discovery.Issuer),
		"  registration_mode: "+valueOrDash(o.discovery.RegistrationMode)+"  rp_id_mode: "+valueOrDash(o.discovery.RPIDMode),
		"  acr: "+strings.Join(o.discovery.ACRValuesSupported, ", "),
		"",
		"  "+m.st.modalTitle.Render("Public JWKS"),
		fmt.Sprintf("  keys: %d", len(o.jwks.Keys)),
	)
	for i, key := range o.jwks.Keys {
		if i >= 3 {
			break
		}
		lines = append(lines, fmt.Sprintf("  kid:%v alg:%v use:%v", key["kid"], key["alg"], key["use"]))
	}
	if len(o.errs) > 0 {
		lines = append(lines, "", "  "+m.st.errText.Render("Errors"), "  "+m.st.errText.Render(strings.Join(o.errs, "; ")))
	}
	if !m.lastRefresh.IsZero() {
		lines = append(lines, "", "  "+m.st.dimText.Render("refreshed "+m.lastRefresh.Format("15:04:05")+" · press r to refresh"))
	}
	out := make([]string, 0, height)
	for _, line := range lines {
		out = append(out, padRight(ansi.Truncate(line, m.width, "…"), m.width))
	}
	for len(out) < height {
		out = append(out, "")
	}
	if len(out) > height {
		out = out[:height]
	}
	return out
}

type column struct {
	title string
	width int
}

func columnsFor(view viewID, width int) []column {
	switch view {
	case viewUsers:
		email := max(12, width-22-12-8-6-9-16-6)
		return []column{{"sub", 22}, {"username", 12}, {"email", email}, {"status", 8}, {"keys", 6}, {"pwd", 9}, {"created", 16}}
	case viewRoles, viewGroups:
		desc := max(12, width-24-16-4)
		return []column{{"name", 24}, {"description", desc}, {"created", 16}}
	case viewInvites:
		label := max(10, width-28-10-16-16-5)
		return []column{{"invite", 28}, {"label", label}, {"status", 10}, {"created", 16}, {"expires", 16}}
	case viewAudit:
		target := max(10, width-16-24-20-4)
		return []column{{"time", 16}, {"action", 24}, {"actor", 20}, {"target", target}}
	}
	return nil
}

func (m Model) tableLines(height int) []string {
	b := m.currentBrowser()
	cols := columnsFor(m.view, m.width)
	lines := make([]string, 0, height)
	var header strings.Builder
	for i, col := range cols {
		if i > 0 {
			header.WriteString(" ")
		}
		header.WriteString(m.st.column.Render(pad(col.title, col.width)))
	}
	lines = append(lines, padRight(header.String(), m.width))
	available := max(0, height-1)
	switch {
	case b.loading && !b.loaded:
		lines = append(lines, padRight("  loading…", m.width))
	case b.err != nil:
		lines = append(lines, padRight("  "+m.st.errText.Render(errorText(b.err)), m.width))
	case len(b.rows) == 0:
		lines = append(lines, padRight("  no rows", m.width))
	default:
		for i := 0; i < available; i++ {
			ri := b.offset + i
			if ri >= len(b.rows) {
				break
			}
			row := b.rows[ri]
			var line strings.Builder
			for ci, col := range cols {
				if ci > 0 {
					line.WriteString(" ")
				}
				cell := ""
				if ci < len(row.cells) {
					cell = safe(row.cells[ci])
				}
				line.WriteString(pad(cell, col.width))
			}
			text := padRight(line.String(), m.width)
			if ri == b.cursor {
				text = m.st.cursor.Render(ansi.Strip(text))
			}
			lines = append(lines, text)
		}
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return lines
}

func (m Model) filterLine() string {
	b := m.currentBrowser()
	label := "q"
	if m.view == viewInvites {
		label = "status"
	}
	prompt := m.st.accent.Render("/"+label+" ") + safe(b.filterDraft) + m.st.accent.Render("█")
	return padRight(" "+prompt, m.width)
}

func (m Model) statusLine() string {
	left := ""
	if m.view != viewOverview {
		b := m.currentBrowser()
		parts := []string{"sort:" + sortFields(m.view)[b.sortIndex], "order:" + orderString(b.orderAsc)}
		if b.filterText != "" {
			parts = append(parts, "filter:"+b.filterText)
		}
		if b.auditAction != "" || b.auditActor != "" || b.auditTarget != "" {
			parts = append(parts, fmt.Sprintf("audit:%s/%s/%s", b.auditAction, b.auditActor, b.auditTarget))
		}
		if b.nextCursor != "" {
			parts = append(parts, "next-page")
		}
		if b.loading {
			parts = append(parts, "loading…")
		}
		left = strings.Join(parts, "  ·  ")
	}
	right := m.status
	if right == "" {
		right = "ready"
	}
	gap := m.width - ansi.StringWidth(left) - ansi.StringWidth(right) - 2
	if gap < 1 {
		gap = 1
	}
	line := m.st.footerDim.Render(" "+left+strings.Repeat(" ", gap)+" ") + m.st.footer.Render(safe(right)+" ")
	return padRight(line, m.width)
}

func (m Model) hintLine() string {
	hints := "1-6/tab views · ↑↓/jk move · enter inspect · / filter · s/o sort/order · n/b page · c create · d delete · p profile · r refresh · ? help · q quit"
	if m.view == viewGroups {
		hints = "enter inspect · a attach role · x detach role · c create group · d delete group · / filter · n/b page · p profile · ? help"
	}
	if m.view == viewUsers {
		hints = "enter inspector · v verify email · / filter · s/o sort/order · n/b page · d GDPR erase · p profile · r refresh · ? help"
	}
	return m.st.footerDim.Render(padRight(" "+hints, m.width))
}
