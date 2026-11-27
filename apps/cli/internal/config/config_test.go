package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadPermissionsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "komisarctl", "config.json")
	file := NewFile()
	file.ActiveProfile = "local"
	file.Profiles["local"] = Profile{
		URL:              "http://localhost:3000",
		ClientID:         "default",
		ClientSecretEnv:  "KOMISAR_CLIENT_SECRET",
		ClientSecret:     "stored-secret",
		OperatorTokenEnv: "KOMISAR_OPERATOR_TOKEN",
		OperatorToken:    "stored-token",
		Theme:            "dark",
		DefaultLimit:     25,
	}
	if err := Save(path, file); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config permissions = %o, want 600", got)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ActiveProfile != "local" || loaded.Profiles["local"].ClientSecret != "stored-secret" || loaded.Profiles["local"].OperatorToken != "stored-token" {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}
	redacted := Redacted(loaded)
	if redacted.Profiles["local"].ClientSecret == "stored-secret" || redacted.Profiles["local"].OperatorToken == "stored-token" {
		t.Fatal("redacted config contains stored secret")
	}
	data, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "stored-secret") || strings.Contains(string(data), "stored-token") {
		t.Fatalf("redacted JSON leaks secret: %s", data)
	}
	if SecretSource(loaded.Profiles["local"]) != "env:KOMISAR_CLIENT_SECRET" {
		t.Fatalf("unexpected secret source: %s", SecretSource(loaded.Profiles["local"]))
	}
	if OperatorTokenSource(loaded.Profiles["local"]) != "env:KOMISAR_OPERATOR_TOKEN" {
		t.Fatalf("unexpected token source: %s", OperatorTokenSource(loaded.Profiles["local"]))
	}
}

func TestDefaultPathUsesXDGConfigHome(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	want := filepath.Join(dir, "komisarctl", "config.json")
	if path != want {
		t.Fatalf("DefaultPath = %q, want %q", path, want)
	}
}

func TestRedactedStripsURLUserinfo(t *testing.T) {
	file := NewFile()
	file.Profiles["manual"] = Profile{URL: "http://user:secret@example.test", ClientID: "client", ClientSecret: "secret", OperatorToken: "token"}
	redacted := Redacted(file)
	profile := redacted.Profiles["manual"]
	if strings.Contains(profile.URL, "secret") || strings.Contains(profile.ClientSecret, "secret") || strings.Contains(profile.OperatorToken, "token") {
		t.Fatalf("redaction leaked secret material: %+v", profile)
	}
	if profile.URL != "http://example.test" {
		t.Fatalf("URL userinfo not stripped: %q", profile.URL)
	}
}

func TestResolvePrecedenceFlagEnvProfileDefaults(t *testing.T) {
	file := NewFile()
	file.ActiveProfile = "prod"
	file.Theme = "dark"
	file.DefaultLimit = 40
	file.Profiles["prod"] = Profile{
		URL:              "https://profile.example.com/",
		ClientID:         "profile-id",
		ClientSecretEnv:  "PROFILE_SECRET",
		ClientSecret:     "stored-profile-secret",
		OperatorTokenEnv: "PROFILE_TOKEN",
		OperatorToken:    "stored-profile-token",
		Theme:            "light",
		DefaultLimit:     25,
	}
	env := map[string]string{
		"PROFILE_SECRET":        "secret-from-profile-env",
		"PROFILE_TOKEN":         "token-from-profile-env",
		"KOMISAR_URL":           "https://env.example.com/",
		"KOMISAR_CLIENT_ID":     "env-id",
		"KOMISAR_THEME":         "dark",
		"KOMISAR_DEFAULT_LIMIT": "75",
	}
	getenv := func(name string) string { return env[name] }

	resolved, err := Resolve(file, Flags{}, getenv)
	if err != nil {
		t.Fatalf("Resolve env layer: %v", err)
	}
	if resolved.ProfileName != "prod" {
		t.Fatalf("profile = %q", resolved.ProfileName)
	}
	if resolved.URL != "https://env.example.com" {
		t.Fatalf("env URL did not override profile: %q", resolved.URL)
	}
	if resolved.ClientID != "env-id" {
		t.Fatalf("env client id did not override profile: %q", resolved.ClientID)
	}
	if resolved.ClientSecret != "secret-from-profile-env" {
		t.Fatalf("profile secret env was not resolved: %q", resolved.ClientSecret)
	}
	if resolved.OperatorToken != "token-from-profile-env" {
		t.Fatalf("profile token env was not resolved: %q", resolved.OperatorToken)
	}
	if resolved.Theme != "dark" || resolved.DefaultLimit != 75 {
		t.Fatalf("env theme/limit not applied: %+v", resolved)
	}

	flags := Flags{
		URL:               "https://flag.example.com/",
		ClientID:          "flag-id",
		ClientSecret:      "flag-secret",
		OperatorToken:     "flag-token",
		Theme:             "light",
		DefaultLimit:      10,
		DefaultLimitIsSet: true,
	}
	resolved, err = Resolve(file, flags, getenv)
	if err != nil {
		t.Fatalf("Resolve flag layer: %v", err)
	}
	if resolved.URL != "https://flag.example.com" || resolved.ClientID != "flag-id" || resolved.ClientSecret != "flag-secret" || resolved.OperatorToken != "flag-token" {
		t.Fatalf("flags did not win: %+v", resolved)
	}
	if resolved.Theme != "light" || resolved.DefaultLimit != 10 {
		t.Fatalf("flag theme/limit did not win: %+v", resolved)
	}

	// With no env or flags, profile values win over compiled defaults.
	resolved, err = Resolve(file, Flags{}, func(string) string {
		if file.Profiles["prod"].ClientSecretEnv == "PROFILE_SECRET" {
			return ""
		}
		return ""
	})
	if err != nil {
		t.Fatalf("Resolve profile layer: %v", err)
	}
	if resolved.URL != "https://profile.example.com" || resolved.ClientID != "profile-id" || resolved.ClientSecret != "stored-profile-secret" || resolved.OperatorToken != "stored-profile-token" {
		t.Fatalf("profile layer mismatch: %+v", resolved)
	}
	if resolved.Theme != "light" || resolved.DefaultLimit != 25 {
		t.Fatalf("profile theme/limit mismatch: %+v", resolved)
	}
}

func TestResolveEnvironmentProfileSelectionAndGenericFallbacks(t *testing.T) {
	file := NewFile()
	file.ActiveProfile = "one"
	file.Profiles["one"] = Profile{URL: "http://one.example.com", ClientID: "one"}
	file.Profiles["two"] = Profile{URL: "http://two.example.com", ClientID: "two"}
	env := map[string]string{
		"KOMISAR_PROFILE": "two",
		"KOMISAR_URL":     "http://env.example.com",
		"CLIENT_ID":       "generic-id",
		"CLIENT_SECRET":   "generic-secret",
		"OPERATOR_TOKEN":  "generic-token",
	}
	resolved, err := Resolve(file, Flags{}, func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.ProfileName != "two" || resolved.URL != "http://env.example.com" || resolved.ClientID != "generic-id" || resolved.ClientSecret != "generic-secret" || resolved.OperatorToken != "generic-token" {
		t.Fatalf("unexpected resolution: %+v", resolved)
	}
	if resolved.ProfileName != "two" || file.Profiles[resolved.ProfileName].URL != "http://two.example.com" {
		t.Fatal("environment profile was not selected")
	}
}

func TestResolveIgnoresDemoAPIURLVariable(t *testing.T) {
	file := NewFile()
	file.ActiveProfile = "one"
	file.Profiles["one"] = Profile{URL: "http://one.example.com", ClientID: "one"}
	env := map[string]string{"KOMISAR_API_URL": "http://demo-only.example.com"}
	resolved, err := Resolve(file, Flags{}, func(name string) string { return env[name] })
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.URL != "http://one.example.com" {
		t.Fatalf("KOMISAR_API_URL must not configure the CLI; URL = %q", resolved.URL)
	}
}

func TestResolveRejectsUnsafeOrInvalidValues(t *testing.T) {
	file := NewFile()
	if _, err := Resolve(file, Flags{URL: "http://user:pw@example.com"}, func(string) string { return "" }); err == nil {
		t.Fatal("embedded credentials accepted")
	}
	if _, err := Resolve(file, Flags{Theme: "solarized"}, func(string) string { return "" }); err == nil {
		t.Fatal("invalid theme accepted")
	}
	if _, err := Resolve(file, Flags{DefaultLimit: 501, DefaultLimitIsSet: true}, func(string) string { return "" }); err == nil {
		t.Fatal("invalid limit accepted")
	}
	file.ActiveProfile = "missing"
	if _, err := Resolve(file, Flags{}, func(string) string { return "" }); err == nil {
		t.Fatal("missing active profile accepted")
	}
}
