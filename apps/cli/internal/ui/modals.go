package ui

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
	"github.com/charmbracelet/x/ansi"
)

func (m Model) openCreateInput() (tea.Model, tea.Cmd) {
	switch m.view {
	case viewRoles:
		m.input = inputState{
			purpose: inputCreateRole,
			title:   "Create role",
			fields:  []inputField{{label: "name", required: true}, {label: "description"}},
		}
		m.modal = modalInput
	case viewGroups:
		m.input = inputState{
			purpose: inputCreateGroup,
			title:   "Create group",
			fields:  []inputField{{label: "name", required: true}, {label: "description"}},
		}
		m.modal = modalInput
	case viewInvites:
		m.input = inputState{
			purpose: inputCreateInvite,
			title:   "Mint registration invite",
			fields:  []inputField{{label: "label"}, {label: "expires in seconds", placeholder: "604800"}},
		}
		m.modal = modalInput
	default:
		m.status = "create is available in Roles, Groups, and Invites"
	}
	return m, nil
}

func (m Model) openDeleteConfirm() (tea.Model, tea.Cmd) {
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
		m.confirm = confirmState{
			kind:    confirmEraseUser,
			title:   "GDPR erase user",
			message: "Erase the user, credentials, recovery codes, and verification rows. This cannot be undone.",
			target:  user.Sub,
			userSub: user.Sub,
		}
		m.modal = modalConfirm
	case viewRoles:
		role, ok := row.item.(client.Role)
		if !ok {
			return m, nil
		}
		m.confirm = confirmState{kind: confirmDeleteRole, title: "Delete role", message: "Assignments inherited through this role will be removed.", target: role.Name}
		m.modal = modalConfirm
	case viewGroups:
		group, ok := row.item.(client.Group)
		if !ok {
			return m, nil
		}
		m.confirm = confirmState{kind: confirmDeleteGroup, title: "Delete group", message: "Memberships and group-role inheritance rows will be removed.", target: group.Name}
		m.modal = modalConfirm
	case viewInvites:
		invite, ok := row.item.(client.Invite)
		if !ok {
			return m, nil
		}
		m.confirm = confirmState{kind: confirmRevokeInvite, title: "Revoke invite", message: "The unused registration invite will be hard-deleted.", target: invite.InviteID}
		m.modal = modalConfirm
	}
	return m, nil
}

func (m Model) openGroupRoleInput(purpose inputPurpose) (tea.Model, tea.Cmd) {
	row := m.selectedRow()
	if row == nil {
		return m, nil
	}
	group, ok := row.item.(client.Group)
	if !ok {
		return m, nil
	}
	title := "Attach role to group " + group.Name
	if purpose == inputDetachGroupRole {
		title = "Detach role from group " + group.Name
	}
	m.input = inputState{
		purpose: purpose,
		title:   title,
		context: group.Name,
		fields:  []inputField{{label: "role", required: true}},
	}
	m.modal = modalInput
	return m, nil
}

// openVerifyEmailInput starts the RP-credentialed email verification flow for
// a user. The field is prefilled with the account's stored email so the common
// "verify existing address" case is one keypress; editing targets a new one.
func (m Model) openVerifyEmailInput(user client.User, returnModal modalID) (tea.Model, tea.Cmd) {
	email := ""
	if user.Email != nil {
		email = *user.Email
	}
	m.input = inputState{
		purpose:     inputVerifyEmail,
		title:       "Start email verification for " + user.Sub,
		context:     user.Sub,
		returnModal: returnModal,
		fields:      []inputField{{label: "email", value: email, required: true}},
	}
	m.modal = modalInput
	return m, nil
}

func (m Model) openUserInput(purpose inputPurpose) (tea.Model, tea.Cmd) {
	if m.detail == nil {
		return m, nil
	}
	sub := m.detail.user.Sub
	var title string
	var field inputField
	switch purpose {
	case inputSetPassword:
		title = "Set password for " + sub
		m.input = inputState{
			purpose:     purpose,
			title:       title,
			context:     sub,
			returnModal: modalUserDetail,
			fields:      []inputField{{label: "username (optional)"}, {label: "password", secret: true, required: true}},
		}
		m.modal = modalInput
		return m, nil
	case inputAssignUserRole:
		title = "Assign role to " + sub
		field = inputField{label: "role", required: true}
	case inputRevokeUserRole:
		title = "Revoke direct role from " + sub
		field = inputField{label: "role", required: true}
	case inputAddUserGroup:
		title = "Add " + sub + " to group"
		field = inputField{label: "group", required: true}
	case inputRemoveUserGroup:
		title = "Remove " + sub + " from group"
		field = inputField{label: "group", required: true}
	}
	m.input = inputState{purpose: purpose, title: title, context: sub, returnModal: modalUserDetail, fields: []inputField{field}}
	m.modal = modalInput
	return m, nil
}

func operationCmd(api client.OperatorAPI, reload viewID, detailSub, message string, fn func(context.Context) error) tea.Cmd {
	return func() tea.Msg {
		err := fn(context.Background())
		return opDoneMsg{message: message, reloadView: reload, detailSub: detailSub, err: err}
	}
}

func (m Model) submitInput() (tea.Model, tea.Cmd) {
	input := m.input
	values := make([]string, len(input.fields))
	for i, field := range input.fields {
		values[i] = strings.TrimSpace(field.value)
		if field.required && values[i] == "" {
			m.status = field.label + " is required"
			return m, nil
		}
	}
	returnModal := input.returnModal
	m.input = inputState{}
	m.modal = returnModal
	api := m.api

	switch input.purpose {
	case inputCreateRole:
		name, description := values[0], values[1]
		return m, operationCmd(api, viewRoles, "", "role created: "+name, func(ctx context.Context) error {
			_, err := api.CreateRole(ctx, name, description)
			return err
		})
	case inputCreateGroup:
		name, description := values[0], values[1]
		return m, operationCmd(api, viewGroups, "", "group created: "+name, func(ctx context.Context) error {
			_, err := api.CreateGroup(ctx, name, description)
			return err
		})
	case inputCreateInvite:
		expires := 0
		if values[1] != "" {
			parsed, err := strconv.Atoi(values[1])
			if err != nil || parsed < 1 || parsed > 31_536_000 {
				m.modal = modalInput
				m.input = input
				m.status = "expires in seconds must be between 1 and 31536000"
				return m, nil
			}
			expires = parsed
		}
		label := values[0]
		return m, func() tea.Msg {
			invite, err := api.CreateInvite(context.Background(), client.InviteCreateRequest{Label: label, ExpiresInSeconds: expires})
			if err != nil {
				return opDoneMsg{err: err}
			}
			copyInvite := invite
			return opDoneMsg{message: "invite minted: " + invite.InviteID, reloadView: viewInvites, invite: &copyInvite}
		}
	case inputSetPassword:
		sub, username, password := input.context, values[0], values[1]
		return m, operationCmd(api, viewUsers, sub, "password set for "+sub, func(ctx context.Context) error {
			_, err := api.SetPassword(ctx, client.PasswordSetRequest{Sub: sub, Username: username, Password: password})
			return err
		})
	case inputAssignUserRole:
		sub, role := input.context, values[0]
		return m, operationCmd(api, viewUsers, sub, "role assigned: "+role, func(ctx context.Context) error {
			return api.AssignUserRole(ctx, sub, role)
		})
	case inputRevokeUserRole:
		sub, role := input.context, values[0]
		return m, operationCmd(api, viewUsers, sub, "role revoked: "+role, func(ctx context.Context) error {
			return api.RevokeUserRole(ctx, sub, role)
		})
	case inputAddUserGroup:
		sub, group := input.context, values[0]
		return m, operationCmd(api, viewUsers, sub, "group added: "+group, func(ctx context.Context) error {
			return api.AddUserGroup(ctx, sub, group)
		})
	case inputRemoveUserGroup:
		sub, group := input.context, values[0]
		return m, operationCmd(api, viewUsers, sub, "group removed: "+group, func(ctx context.Context) error {
			return api.RemoveUserGroup(ctx, sub, group)
		})
	case inputAttachGroupRole:
		group, role := input.context, values[0]
		return m, operationCmd(api, viewGroups, "", "role attached: "+role+" -> "+group, func(ctx context.Context) error {
			return api.AssignGroupRole(ctx, group, role)
		})
	case inputDetachGroupRole:
		group, role := input.context, values[0]
		return m, operationCmd(api, viewGroups, "", "role detached: "+role+" -> "+group, func(ctx context.Context) error {
			return api.RemoveGroupRole(ctx, group, role)
		})
	case inputVerifyEmail:
		sub, email := input.context, values[0]
		return m, operationCmd(api, viewUsers, sub, "verification email sent: "+email+" -> "+sub, func(ctx context.Context) error {
			return api.StartEmailVerification(ctx, client.EmailVerifyStartRequest{Sub: sub, Email: email})
		})
	case inputAuditFilter:
		b := m.browser(viewAudit)
		b.auditAction, b.auditActor, b.auditTarget = values[0], values[1], values[2]
		m.modal = modalNone
		m.view = viewAudit
		return m.resetPagingAndLoad()
	}
	return m, nil
}

func (m Model) updateInput(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		returnModal := m.input.returnModal
		m.input = inputState{}
		m.modal = returnModal
		return m, nil
	case "ctrl+c":
		return m, tea.Quit
	case "tab", "down":
		m.input.focus = (m.input.focus + 1) % len(m.input.fields)
		return m, nil
	case "shift+tab", "up":
		m.input.focus = (m.input.focus + len(m.input.fields) - 1) % len(m.input.fields)
		return m, nil
	case "enter":
		if m.input.focus < len(m.input.fields)-1 {
			m.input.focus++
			return m, nil
		}
		return m.submitInput()
	case "backspace":
		field := &m.input.fields[m.input.focus]
		if field.value != "" {
			runes := []rune(field.value)
			field.value = string(runes[:len(runes)-1])
		}
		return m, nil
	case "ctrl+u":
		m.input.fields[m.input.focus].value = ""
		return m, nil
	}
	if text := msg.Key().Text; text != "" {
		m.input.fields[m.input.focus].value += safe(text)
	}
	return m, nil
}

func (m Model) executeConfirm() (tea.Model, tea.Cmd) {
	confirm := m.confirm
	m.confirm = confirmState{}
	m.modal = confirm.returnModal
	api := m.api
	switch confirm.kind {
	case confirmDeleteRole:
		return m, operationCmd(api, viewRoles, "", "role deleted: "+confirm.target, func(ctx context.Context) error {
			return api.DeleteRole(ctx, confirm.target)
		})
	case confirmDeleteGroup:
		return m, operationCmd(api, viewGroups, "", "group deleted: "+confirm.target, func(ctx context.Context) error {
			return api.DeleteGroup(ctx, confirm.target)
		})
	case confirmRevokeInvite:
		return m, operationCmd(api, viewInvites, "", "invite revoked: "+confirm.target, func(ctx context.Context) error {
			return api.RevokeInvite(ctx, confirm.target)
		})
	case confirmRevokeCredential:
		sub := confirm.userSub
		credentialID := confirm.credentialID
		return m, operationCmd(api, viewUsers, sub, "credential revoked: "+credentialID, func(ctx context.Context) error {
			_, err := api.RevokeCredential(ctx, sub, credentialID)
			return err
		})
	case confirmEraseUser:
		sub := confirm.userSub
		m.detail = nil
		m.modal = modalNone
		return m, operationCmd(api, viewUsers, "", "user erased: "+sub, func(ctx context.Context) error {
			return api.EraseUser(ctx, sub)
		})
	}
	return m, nil
}

func (m Model) updateUserDetail(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.detail == nil {
		m.modal = modalNone
		return m, nil
	}
	switch msg.String() {
	case "esc", "enter", "q":
		m.modal = modalNone
		m.detail = nil
		return m, nil
	case "ctrl+c":
		return m, tea.Quit
	case "up", "k":
		if m.detail.credentialCursor > 0 {
			m.detail.credentialCursor--
		}
	case "down", "j":
		if m.detail.credentialCursor+1 < len(m.detail.credentials) {
			m.detail.credentialCursor++
		}
	case "w":
		return m.openUserInput(inputSetPassword)
	case "v":
		return m.openVerifyEmailInput(m.detail.user, modalUserDetail)
	case "a":
		return m.openUserInput(inputAssignUserRole)
	case "x":
		return m.openUserInput(inputRevokeUserRole)
	case "g":
		return m.openUserInput(inputAddUserGroup)
	case "u":
		return m.openUserInput(inputRemoveUserGroup)
	case "d":
		if len(m.detail.credentials) == 0 {
			m.status = "no credential selected"
			return m, nil
		}
		credential := m.detail.credentials[m.detail.credentialCursor]
		m.confirm = confirmState{
			kind:         confirmRevokeCredential,
			title:        "Revoke passkey credential",
			message:      "The passkey will no longer authenticate this user.",
			target:       credential.CredentialID,
			userSub:      m.detail.user.Sub,
			credentialID: credential.CredentialID,
			returnModal:  modalUserDetail,
		}
		m.modal = modalConfirm
		return m, nil
	case "e":
		m.confirm = confirmState{
			kind:        confirmEraseUser,
			title:       "GDPR erase user",
			message:     "Erase the user, credentials, recovery codes, and verification rows. This cannot be undone.",
			target:      m.detail.user.Sub,
			userSub:     m.detail.user.Sub,
			returnModal: modalUserDetail,
		}
		m.modal = modalConfirm
		return m, nil
	}
	return m, nil
}

func (m Model) updateModal(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch m.modal {
	case modalHelp, modalAuditDetail, modalInviteToken:
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		default:
			closingInvite := m.modal == modalInviteToken
			m.modal = modalNone
			if closingInvite {
				m.inviteToken = nil
			}
			return m, nil
		}
	case modalProfiles:
		names := m.configFile.ProfileNames()
		switch msg.String() {
		case "esc", "q":
			m.modal = modalNone
		case "ctrl+c":
			return m, tea.Quit
		case "up", "k":
			if m.profileCursor > 0 {
				m.profileCursor--
			}
		case "down", "j":
			if m.profileCursor+1 < len(names) {
				m.profileCursor++
			}
		case "enter":
			if len(names) == 0 {
				m.modal = modalNone
				return m, nil
			}
			name := names[m.profileCursor]
			m.status = "switching profile…"
			return m, m.switchProfileCmd(name)
		}
		return m, nil
	case modalInput:
		return m.updateInput(msg)
	case modalConfirm:
		switch msg.String() {
		case "enter", "y":
			return m.executeConfirm()
		case "esc", "n", "q":
			m.modal = m.confirm.returnModal
			m.confirm = confirmState{}
			return m, nil
		case "ctrl+c":
			return m, tea.Quit
		}
		return m, nil
	case modalUserDetail:
		return m.updateUserDetail(msg)
	}
	return m, nil
}

// ---------- modal rendering ----------

func (m Model) overlayModal(body string) string {
	var box string
	switch m.modal {
	case modalHelp:
		box = m.st.modal.Render(helpText(m.st))
	case modalProfiles:
		box = m.profilesBox()
	case modalInput:
		box = m.inputBox()
	case modalConfirm:
		box = m.confirmBox()
	case modalUserDetail:
		box = m.userDetailBox()
	case modalAuditDetail:
		box = m.auditDetailBox()
	case modalInviteToken:
		box = m.inviteTokenBox()
	}
	if box == "" {
		return body
	}
	bl := strings.Split(body, "\n")
	bx := strings.Split(box, "\n")
	bw := 0
	for _, line := range bx {
		if width := ansi.StringWidth(line); width > bw {
			bw = width
		}
	}
	x0 := max(0, (m.width-bw)/2)
	y0 := max(0, (m.height-len(bx))/2)
	for i, line := range bx {
		y := y0 + i
		if y >= len(bl) {
			break
		}
		row := padRight(bl[y], m.width)
		left := ansi.Cut(row, 0, min(x0, m.width))
		rightStart := min(m.width, x0+bw)
		right := ansi.Cut(row, rightStart, m.width)
		if x0 >= m.width {
			bl[y] = row
			continue
		}
		bl[y] = left + pad(line, min(bw, m.width-x0)) + right
	}
	return strings.Join(bl, "\n")
}

func (m Model) profilesBox() string {
	names := m.configFile.ProfileNames()
	lines := []string{m.st.modalTitle.Render("Switch profile"), ""}
	if len(names) == 0 {
		lines = append(lines, "  no profiles configured")
	} else {
		for i, name := range names {
			profile := m.configFile.Profiles[name]
			cursor := "  "
			if i == m.profileCursor {
				cursor = m.st.accent.Render("› ")
			}
			active := ""
			if name == m.cfg.ProfileName {
				active = m.st.ok.Render(" active")
			}
			lines = append(lines, fmt.Sprintf("%s%s%s  %s  clientId:%s", cursor, safe(name), active, safe(config.DisplayURL(profile.URL)), safe(profile.ClientID)))
		}
	}
	lines = append(lines, "", m.st.dimText.Render("enter switch · esc cancel"))
	return m.st.modal.Render(strings.Join(lines, "\n"))
}

func (m Model) inputBox() string {
	lines := []string{m.st.modalTitle.Render(m.input.title), ""}
	for i, field := range m.input.fields {
		focus := "  "
		if i == m.input.focus {
			focus = m.st.accent.Render("› ")
		}
		value := field.value
		if value == "" && field.placeholder != "" {
			value = m.st.dimText.Render(field.placeholder)
		} else if field.secret {
			value = strings.Repeat("•", len([]rune(field.value)))
		} else {
			value = safe(value)
		}
		required := ""
		if field.required {
			required = m.st.warn.Render(" *")
		}
		lines = append(lines, fmt.Sprintf("%s%-22s %s%s", focus, field.label, value, required))
	}
	lines = append(lines, "", m.st.dimText.Render("tab/↑↓ field · enter next/submit · esc cancel"))
	return m.st.modal.Render(strings.Join(lines, "\n"))
}

func (m Model) confirmBox() string {
	lines := []string{
		m.st.errText.Render(m.confirm.title),
		"",
		"  " + safe(m.confirm.target),
		"",
		safe(m.confirm.message),
		"",
		m.st.key.Render("enter/y") + " confirm   " + m.st.dimText.Render("esc/n cancel"),
	}
	return m.st.modalDanger.Render(strings.Join(lines, "\n"))
}

func credentialSummary(credential client.Credential) string {
	lastUsed := "-"
	if credential.LastUsedAt != nil {
		lastUsed = fmtEpoch(*credential.LastUsedAt)
	}
	return fmt.Sprintf("%s  %s  created:%s last:%s", credential.CredentialID, ptrString(credential.DeviceName), fmtEpoch(credential.CreatedAt), lastUsed)
}

func (m Model) userDetailBox() string {
	if m.detail == nil {
		return ""
	}
	d := m.detail
	lines := []string{
		m.st.modalTitle.Render("User inspector"),
		"",
		"sub: " + safe(d.user.Sub),
		"username: " + ptrString(d.user.Username) + "  email: " + ptrString(d.user.Email) + "  emailVerified: " + boolLabel(d.user.EmailVerified, "yes", "no") + "  status: " + safe(d.user.Status),
		"passkeys: " + strconv.Itoa(d.user.PasskeyCount) + "  password: " + boolLabel(d.user.HasPassword, "set", "not set"),
		"",
	}
	if d.loading {
		lines = append(lines, "loading credentials, roles, and groups…")
	} else if d.err != nil {
		lines = append(lines, m.st.errText.Render(errorText(d.err)))
	} else {
		lines = append(lines, m.st.modalTitle.Render("Passkeys"))
		if len(d.credentials) == 0 {
			lines = append(lines, "  (none)")
		}
		for i, credential := range d.credentials {
			cursor := "  "
			if i == d.credentialCursor {
				cursor = m.st.accent.Render("› ")
			}
			lines = append(lines, cursor+safe(credentialSummary(credential)))
		}
		lines = append(lines,
			"",
			"effective roles: "+firstOrNone(strings.Join(d.roles, ", ")),
			"direct roles: "+firstOrNone(strings.Join(d.directRoles, ", ")),
			"groups: "+firstOrNone(strings.Join(d.groups, ", ")),
		)
	}
	lines = append(lines, "", m.st.dimText.Render("j/k credential · d revoke passkey · w set password · v verify email · a/x role · g/u group · e erase · esc close"))
	return m.st.modal.Render(strings.Join(lines, "\n"))
}

func firstOrNone(value string) string {
	if value == "" {
		return "(none)"
	}
	return safe(value)
}

func (m Model) auditDetailBox() string {
	if m.auditDetail == nil {
		return ""
	}
	event := m.auditDetail
	lines := []string{
		m.st.modalTitle.Render("Audit event"),
		"",
		"id: " + safe(event.ID),
		"time: " + fmtEpoch(event.CreatedAt),
		"action: " + safe(event.Action),
		"actor: " + safe(event.Actor),
		"target: " + ptrString(event.Target),
		"ip: " + ptrString(event.IP),
		"user agent: " + ptrString(event.UA),
		"",
		m.st.dimText.Render("any key to close"),
	}
	return m.st.modal.Render(strings.Join(lines, "\n"))
}

func (m Model) inviteTokenBox() string {
	if m.inviteToken == nil {
		return ""
	}
	lines := []string{
		m.st.modalTitle.Render("Invite minted"),
		"",
		"inviteId: " + safe(m.inviteToken.InviteID),
		"expiresAt: " + fmtEpoch(m.inviteToken.ExpiresAt),
		"",
		m.st.warn.Render("Copy this single-use token now; it is shown exactly once:"),
		safe(m.inviteToken.InviteToken),
		"",
		m.st.dimText.Render("any key to close"),
	}
	return m.st.modal.Render(strings.Join(lines, "\n"))
}

func helpText(st styles) string {
	k := func(s string) string { return st.key.Render(s) }
	rows := [][2]string{
		{"1-6 / tab", "switch tenant, users, roles, groups, invites, audit"},
		{"↑↓ / j k", "move cursor"},
		{"pgup/pgdown", "page within visible rows"},
		{"n / b", "next / previous keyset page"},
		{"enter", "inspect user or audit event"},
		{"/", "filter users/roles/groups by q, invites by status, audit by action/actor/target"},
		{"s / o", "cycle sort column / toggle ascending-descending"},
		{"c", "create role, group, or invite"},
		{"d", "delete/revoke selected resource with confirmation"},
		{"a / x", "attach/detach group roles; assign/revoke user roles in inspector"},
		{"w", "set user password in inspector"},
		{"v", "start email verification for the selected user"},
		{"e", "GDPR erase user in inspector"},
		{"p", "switch active tenant/instance profile"},
		{"r", "refresh current view"},
		{"esc", "close or clear filters"},
		{"q / ctrl+c", "quit"},
	}
	var b strings.Builder
	b.WriteString("Keys\n\n")
	for _, row := range rows {
		b.WriteString(fmt.Sprintf("  %-16s %s\n", k(row[0]), row[1]))
	}
	b.WriteString("\nSecrets are never rendered. Stored profile secrets appear only as •••• in config output.\n\n")
	b.WriteString(st.dimText.Render("any key to close"))
	return b.String()
}
