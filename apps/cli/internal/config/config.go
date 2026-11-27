// Package config loads and resolves komisarctl's XDG configuration profiles.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// DefaultURL is the zero-configuration local API endpoint.
	DefaultURL = "http://localhost:3000"
	// DefaultLimit is intentionally smaller than the API maximum so terminal
	// tables remain readable while scripts can opt into pages up to 500.
	DefaultLimit = 50
	// MaxLimit mirrors the public API's maximum keyset page size.
	MaxLimit = 500
)

// Profile describes one named Komisar instance. Client secrets are
// normally indirections through ClientSecretEnv; ClientSecret exists only as an
// explicit local-development opt-in and is never rendered by the CLI or TUI.
// OperatorToken/OperatorTokenEnv mirror that pattern for the operator bearer
// token that authorizes the management surface.
type Profile struct {
	URL              string `json:"url"`
	ClientID         string `json:"clientId"`
	ClientSecretEnv  string `json:"clientSecretEnv,omitempty"`
	ClientSecret     string `json:"clientSecret,omitempty"`
	OperatorTokenEnv string `json:"operatorTokenEnv,omitempty"`
	OperatorToken    string `json:"operatorToken,omitempty"`
	Theme            string `json:"theme,omitempty"`
	DefaultLimit     int    `json:"defaultLimit,omitempty"`
}

// File is the on-disk ~/.config/komisarctl/config.json schema.
type File struct {
	ActiveProfile string             `json:"activeProfile,omitempty"`
	Theme         string             `json:"theme,omitempty"`
	DefaultLimit  int                `json:"defaultLimit,omitempty"`
	Profiles      map[string]Profile `json:"profiles"`
}

// Flags are explicitly supplied CLI flags. Empty means "not supplied".
type Flags struct {
	URL               string
	ClientID          string
	ClientSecret      string
	OperatorToken     string
	Profile           string
	Theme             string
	DefaultLimit      int
	DefaultLimitIsSet bool
}

// Resolved is the effective configuration after applying flag > environment >
// active profile > defaults precedence.
type Resolved struct {
	ProfileName   string
	URL           string
	ClientID      string
	ClientSecret  string
	OperatorToken string
	Theme         string
	DefaultLimit  int
}

// NewFile returns an empty configuration file with a non-nil profile map.
func NewFile() *File {
	return &File{Profiles: map[string]Profile{}, Theme: "dark", DefaultLimit: DefaultLimit}
}

// DefaultPath follows XDG: $XDG_CONFIG_HOME/komisarctl/config.json, falling
// back to ~/.config/komisarctl/config.json.
func DefaultPath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "komisarctl", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".config", "komisarctl", "config.json"), nil
}

// Load reads path. A missing file is not an error; it is a fresh configuration.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return NewFile(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return NewFile(), nil
	}
	var file File
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if file.Profiles == nil {
		file.Profiles = map[string]Profile{}
	}
	return &file, nil
}

// Save atomically writes the config with 0600 permissions. The parent config
// directory is created with 0700 so profile material is not world-readable.
func Save(path string, file *File) error {
	if file == nil {
		return errors.New("cannot save nil config")
	}
	if file.Profiles == nil {
		file.Profiles = map[string]Profile{}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	// Best-effort hardening for pre-existing directories.
	_ = os.Chmod(filepath.Dir(path), 0o700)
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config.json-*")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secure config: %w", err)
	}
	return nil
}

func firstEnv(getenv func(string) string, names ...string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, name := range names {
		if value := getenv(name); value != "" {
			return value
		}
	}
	return ""
}

// NormalizeURL validates and canonicalizes an API base URL. Credentials in the
// URL are deliberately rejected so they cannot leak through logs or errors.
func NormalizeURL(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("URL must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid URL; expected an absolute http(s) URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("invalid URL; only http and https URLs are supported")
	}
	if u.User != nil {
		return "", errors.New("invalid URL; embedded credentials are not supported")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid URL; query strings and fragments are not supported")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func validateTheme(theme string) error {
	if theme != "dark" && theme != "light" {
		return fmt.Errorf("invalid theme %q; expected dark or light", theme)
	}
	return nil
}

func validateLimit(limit int) error {
	if limit < 1 || limit > MaxLimit {
		return fmt.Errorf("defaultLimit must be between 1 and %d", MaxLimit)
	}
	return nil
}

func parseLimit(raw string) (int, error) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("defaultLimit must be a positive integer")
	}
	if err := validateLimit(value); err != nil {
		return 0, err
	}
	return value, nil
}

func selectedProfile(file *File, name string) (Profile, error) {
	if name == "" {
		return Profile{}, nil
	}
	profile, ok := file.Profiles[name]
	if !ok {
		return Profile{}, fmt.Errorf("profile %q not found", name)
	}
	return profile, nil
}

// Resolve applies the precedence chain independently for every setting:
// explicit CLI flags, then KOMISAR_* environment variables,
// then the selected profile, then safe defaults. ClientSecretEnv inside a
// profile is itself a profile-level indirection and is preferred over an
// explicitly stored profile secret.
func Resolve(file *File, flags Flags, getenv func(string) string) (Resolved, error) {
	if file == nil {
		file = NewFile()
	}
	profileName := flags.Profile
	if profileName == "" {
		profileName = firstEnv(getenv, "KOMISAR_PROFILE")
	}
	if profileName == "" {
		profileName = file.ActiveProfile
	}
	profile, err := selectedProfile(file, profileName)
	if err != nil {
		return Resolved{}, err
	}

	resolved := Resolved{
		ProfileName:  profileName,
		URL:          DefaultURL,
		Theme:        "dark",
		DefaultLimit: DefaultLimit,
	}
	if file.Theme != "" {
		resolved.Theme = file.Theme
	}
	if file.DefaultLimit != 0 {
		resolved.DefaultLimit = file.DefaultLimit
	}
	if profile.URL != "" {
		resolved.URL = profile.URL
	}
	if profile.ClientID != "" {
		resolved.ClientID = profile.ClientID
	}
	if profile.Theme != "" {
		resolved.Theme = profile.Theme
	}
	if profile.DefaultLimit != 0 {
		resolved.DefaultLimit = profile.DefaultLimit
	}
	if profile.ClientSecretEnv != "" {
		resolved.ClientSecret = firstEnv(getenv, profile.ClientSecretEnv)
	}
	if resolved.ClientSecret == "" {
		resolved.ClientSecret = profile.ClientSecret
	}
	if profile.OperatorTokenEnv != "" {
		resolved.OperatorToken = firstEnv(getenv, profile.OperatorTokenEnv)
	}
	if resolved.OperatorToken == "" {
		resolved.OperatorToken = profile.OperatorToken
	}

	if value := firstEnv(getenv, "KOMISAR_URL"); value != "" {
		resolved.URL = value
	}
	if value := firstEnv(getenv, "KOMISAR_CLIENT_ID", "CLIENT_ID"); value != "" {
		resolved.ClientID = value
	}
	if value := firstEnv(getenv, "KOMISAR_CLIENT_SECRET", "CLIENT_SECRET"); value != "" {
		resolved.ClientSecret = value
	}
	if value := firstEnv(getenv, "KOMISAR_OPERATOR_TOKEN", "OPERATOR_TOKEN"); value != "" {
		resolved.OperatorToken = value
	}
	if value := firstEnv(getenv, "KOMISAR_THEME"); value != "" {
		resolved.Theme = value
	}
	if value := firstEnv(getenv, "KOMISAR_DEFAULT_LIMIT"); value != "" {
		limit, err := parseLimit(value)
		if err != nil {
			return Resolved{}, err
		}
		resolved.DefaultLimit = limit
	}

	if flags.URL != "" {
		resolved.URL = flags.URL
	}
	if flags.ClientID != "" {
		resolved.ClientID = flags.ClientID
	}
	if flags.ClientSecret != "" {
		resolved.ClientSecret = flags.ClientSecret
	}
	if flags.OperatorToken != "" {
		resolved.OperatorToken = flags.OperatorToken
	}
	if flags.Theme != "" {
		resolved.Theme = flags.Theme
	}
	if flags.DefaultLimitIsSet {
		resolved.DefaultLimit = flags.DefaultLimit
	}

	normalized, err := NormalizeURL(resolved.URL)
	if err != nil {
		return Resolved{}, err
	}
	resolved.URL = normalized
	if err := validateTheme(resolved.Theme); err != nil {
		return Resolved{}, err
	}
	if err := validateLimit(resolved.DefaultLimit); err != nil {
		return Resolved{}, err
	}
	return resolved, nil
}

// ProfileNames returns deterministic profile ordering for display and tests.
func (file *File) ProfileNames() []string {
	if file == nil {
		return nil
	}
	names := make([]string, 0, len(file.Profiles))
	for name := range file.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DisplayURL strips any userinfo before a configured URL is rendered. Profiles
// are validated to reject embedded credentials, but config files can be edited
// manually and display paths must still uphold the no-secret-output invariant.
func DisplayURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return raw
	}
	parsed.User = nil
	return parsed.String()
}

// SecretSource describes where a profile obtains its client secret without
// exposing the secret value.
func SecretSource(profile Profile) string {
	if profile.ClientSecretEnv != "" {
		return "env:" + profile.ClientSecretEnv
	}
	if profile.ClientSecret != "" {
		return "stored:••••"
	}
	return "missing"
}

// OperatorTokenSource describes where a profile obtains its operator token
// without exposing the token value.
func OperatorTokenSource(profile Profile) string {
	if profile.OperatorTokenEnv != "" {
		return "env:" + profile.OperatorTokenEnv
	}
	if profile.OperatorToken != "" {
		return "stored:••••"
	}
	return "missing"
}

// Redacted returns a deep-enough copy suitable for printing or JSON output.
func Redacted(file *File) File {
	if file == nil {
		return *NewFile()
	}
	out := File{
		ActiveProfile: file.ActiveProfile,
		Theme:         file.Theme,
		DefaultLimit:  file.DefaultLimit,
		Profiles:      make(map[string]Profile, len(file.Profiles)),
	}
	for name, profile := range file.Profiles {
		copyProfile := profile
		copyProfile.URL = DisplayURL(copyProfile.URL)
		if copyProfile.ClientSecret != "" {
			copyProfile.ClientSecret = "••••"
		}
		if copyProfile.OperatorToken != "" {
			copyProfile.OperatorToken = "••••"
		}
		out.Profiles[name] = copyProfile
	}
	return out
}
