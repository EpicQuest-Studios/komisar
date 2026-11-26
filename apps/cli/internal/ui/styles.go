package ui

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// styles is rebuilt when the terminal background response arrives so adaptive
// colors remain legible in both light and dark terminals.
type styles struct {
	header      lipgloss.Style
	headerKey   lipgloss.Style
	tab         lipgloss.Style
	activeTab   lipgloss.Style
	footer      lipgloss.Style
	footerDim   lipgloss.Style
	cursor      lipgloss.Style
	column      lipgloss.Style
	accent      lipgloss.Style
	ok          lipgloss.Style
	warn        lipgloss.Style
	errText     lipgloss.Style
	dimText     lipgloss.Style
	key         lipgloss.Style
	modal       lipgloss.Style
	modalDanger lipgloss.Style
	modalTitle  lipgloss.Style
	input       lipgloss.Style
}

func newStyles(dark bool) styles {
	ld := lipgloss.LightDark(dark)
	fg := ld(lipgloss.Color("#303030"), lipgloss.Color("#E6E6E6"))
	dim := ld(lipgloss.Color("#7A7A7A"), lipgloss.Color("#707070"))
	accent := ld(lipgloss.Color("#005F87"), lipgloss.Color("#5FD7FF"))
	good := ld(lipgloss.Color("#176A3A"), lipgloss.Color("#9ECE6A"))
	warnC := ld(lipgloss.Color("#8A5A00"), lipgloss.Color("#E0AF68"))
	errC := ld(lipgloss.Color("#B00020"), lipgloss.Color("#FF6E7E"))
	headerBG := ld(lipgloss.Color("#D7E8F3"), lipgloss.Color("#1F3A4D"))
	cursorBG := ld(lipgloss.Color("#336699"), lipgloss.Color("#4C4468"))

	return styles{
		header:    lipgloss.NewStyle().Foreground(ld(lipgloss.Color("#102A43"), lipgloss.Color("#E6F4FF"))).Background(headerBG).Bold(true),
		headerKey: lipgloss.NewStyle().Foreground(accent).Background(headerBG).Bold(true),
		tab:       lipgloss.NewStyle().Foreground(dim).Background(headerBG),
		activeTab: lipgloss.NewStyle().Foreground(ld(lipgloss.Color("#FFFFFF"), lipgloss.Color("#111111"))).Background(accent).Bold(true),
		footer:    lipgloss.NewStyle().Foreground(fg).Background(ld(lipgloss.Color("#DDDDDD"), lipgloss.Color("#262626"))),
		footerDim: lipgloss.NewStyle().Foreground(dim).Background(ld(lipgloss.Color("#DDDDDD"), lipgloss.Color("#262626"))),
		cursor:    lipgloss.NewStyle().Foreground(ld(lipgloss.Color("#FFFFFF"), lipgloss.Color("#F2F2F2"))).Background(cursorBG),
		column:    lipgloss.NewStyle().Foreground(dim).Bold(true),
		accent:    lipgloss.NewStyle().Foreground(accent).Bold(true),
		ok:        lipgloss.NewStyle().Foreground(good),
		warn:      lipgloss.NewStyle().Foreground(warnC),
		errText:   lipgloss.NewStyle().Foreground(errC),
		dimText:   lipgloss.NewStyle().Foreground(dim),
		key:       lipgloss.NewStyle().Foreground(accent).Bold(true),
		modal: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(accent).
			Padding(0, 2),
		modalDanger: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(errC).
			Padding(0, 2),
		modalTitle: lipgloss.NewStyle().Foreground(accent).Bold(true),
		input:      lipgloss.NewStyle().Foreground(fg),
	}
}

// safe replaces terminal-hostile control bytes in server-supplied strings.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return '?'
		}
		return r
	}, s)
}

func pad(s string, w int) string {
	sw := ansi.StringWidth(s)
	if sw > w {
		return ansi.Truncate(s, w, "")
	}
	return s + strings.Repeat(" ", w-sw)
}

func padRight(s string, w int) string { return pad(s, w) }

func truncMid(s string, w int) string {
	if ansi.StringWidth(s) <= w {
		return s
	}
	if w <= 1 {
		return ansi.Truncate(s, w, "")
	}
	left := w / 2
	right := w - left - 1
	return ansi.Cut(s, 0, left) + "…" + ansi.Cut(s, ansi.StringWidth(s)-right, ansi.StringWidth(s))
}

func ptrString(v *string) string {
	if v == nil || *v == "" {
		return "-"
	}
	return safe(*v)
}

func boolLabel(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return safe(value)
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return safe(*value)
}
