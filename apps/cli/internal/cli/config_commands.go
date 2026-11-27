package cli

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
)

func promptLine(runtime *Runtime, reader *bufio.Reader, label, current string) string {
	if !isTTY(runtime) {
		return current
	}
	if current != "" {
		fmt.Fprintf(stdout(runtime), "%s [%s]: ", label, current)
	} else {
		fmt.Fprintf(stdout(runtime), "%s: ", label)
	}
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return current
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return current
	}
	return line
}

func runConfigCommand(_ context.Context, runtime *Runtime, parsed parsedArgs) error {
	getenv := envOrDefault(runtime)
	path, err := configPath(runtime, getenv)
	if err != nil {
		return err
	}
	file, err := config.Load(path)
	if err != nil {
		return err
	}
	if len(parsed.positionals) < 2 {
		return &usageError{"missing config action; expected init, list, use, set, or show"}
	}
	action := parsed.positionals[1]
	args := parsed.positionals[2:]
	jsonOutput := parsed.bools["json"]

	switch action {
	case "init":
		if len(args) > 1 {
			return &usageError{"invalid arguments; expected: config init [name]"}
		}
		name := parsed.values["name"]
		if name == "" && len(args) == 1 {
			name = args[0]
		}
		if name == "" {
			name = "local"
		}
		reader := bufio.NewReader(stdin(runtime))
		existing := file.Profiles[name]
		urlValue := parsed.values["url"]
		if urlValue == "" {
			urlValue = promptLine(runtime, reader, "API URL", firstNonEmpty(existing.URL, config.DefaultURL))
		}
		clientID := parsed.values["client-id"]
		if clientID == "" {
			clientID = promptLine(runtime, reader, "Client ID", firstNonEmpty(existing.ClientID, "default"))
		}
		secretEnv := parsed.values["client-secret-env"]
		if secretEnv == "" {
			secretEnv = promptLine(runtime, reader, "Client secret environment variable", firstNonEmpty(existing.ClientSecretEnv, "KOMISAR_CLIENT_SECRET"))
		}
		tokenEnv := parsed.values["operator-token-env"]
		if tokenEnv == "" {
			tokenEnv = promptLine(runtime, reader, "Operator token environment variable", firstNonEmpty(existing.OperatorTokenEnv, "KOMISAR_OPERATOR_TOKEN"))
		}
		normalized, err := config.NormalizeURL(urlValue)
		if err != nil {
			return err
		}
		profile := config.Profile{
			URL:              normalized,
			ClientID:         clientID,
			ClientSecretEnv:  secretEnv,
			OperatorTokenEnv: tokenEnv,
			Theme:            firstNonEmpty(parsed.values["theme"], existing.Theme),
		}
		if parsed.values["client-secret"] != "" {
			// Explicit opt-in for local development. The value is written to the
			// 0600 config file but is never echoed back.
			profile.ClientSecret = parsed.values["client-secret"]
		} else {
			profile.ClientSecret = existing.ClientSecret
		}
		if parsed.values["operator-token"] != "" {
			profile.OperatorToken = parsed.values["operator-token"]
		} else {
			profile.OperatorToken = existing.OperatorToken
		}
		if raw := parsed.values["default-limit"]; raw != "" {
			limit, err := strconv.Atoi(raw)
			if err != nil || limit < 1 || limit > config.MaxLimit {
				return fmt.Errorf("--default-limit must be between 1 and %d", config.MaxLimit)
			}
			profile.DefaultLimit = limit
		} else {
			profile.DefaultLimit = existing.DefaultLimit
		}
		file.Profiles[name] = profile
		file.ActiveProfile = name
		if file.Theme == "" {
			file.Theme = "dark"
		}
		if file.DefaultLimit == 0 {
			file.DefaultLimit = config.DefaultLimit
		}
		if err := config.Save(path, file); err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(stdout(runtime), map[string]any{"ok": true, "activeProfile": name, "config": config.Redacted(file)})
		}
		fmt.Fprintf(stdout(runtime), "profile initialized: %s (%s)\n", name, normalized)
		fmt.Fprintln(stdout(runtime), "config:", path)
		return nil

	case "list":
		names := file.ProfileNames()
		if jsonOutput {
			type row struct {
				Name          string `json:"name"`
				Active        bool   `json:"active"`
				URL           string `json:"url"`
				ClientID      string `json:"clientId"`
				ClientSecret  string `json:"clientSecret"`
				OperatorToken string `json:"operatorToken"`
				Theme         string `json:"theme,omitempty"`
				DefaultLimit  int    `json:"defaultLimit,omitempty"`
			}
			rows := make([]row, 0, len(names))
			for _, name := range names {
				profile := file.Profiles[name]
				rows = append(rows, row{
					Name:          name,
					Active:        name == file.ActiveProfile,
					URL:           profile.URL,
					ClientID:      profile.ClientID,
					ClientSecret:  config.SecretSource(profile),
					OperatorToken: config.OperatorTokenSource(profile),
					Theme:         profile.Theme,
					DefaultLimit:  profile.DefaultLimit,
				})
			}
			return writeJSON(stdout(runtime), map[string]any{"profiles": rows})
		}
		if len(names) == 0 {
			fmt.Fprintln(stdout(runtime), "no profiles; run: komisarctl config init")
			return nil
		}
		for _, name := range names {
			profile := file.Profiles[name]
			marker := " "
			if name == file.ActiveProfile {
				marker = "*"
			}
			fmt.Fprintf(stdout(runtime), "%s %s\t%s\tclientId:%s\tsecret:%s\ttoken:%s\n", marker, name, profile.URL, profile.ClientID, config.SecretSource(profile), config.OperatorTokenSource(profile))
		}
		return nil

	case "use":
		if len(args) != 1 {
			return &usageError{"invalid arguments; expected: config use <profile>"}
		}
		name := args[0]
		if _, ok := file.Profiles[name]; !ok {
			return fmt.Errorf("profile %q not found", name)
		}
		file.ActiveProfile = name
		if err := config.Save(path, file); err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(stdout(runtime), map[string]any{"ok": true, "activeProfile": name})
		}
		fmt.Fprintln(stdout(runtime), "active profile:", name)
		return nil

	case "show":
		redacted := config.Redacted(file)
		if jsonOutput {
			return writeJSON(stdout(runtime), redacted)
		}
		fmt.Fprintln(stdout(runtime), "config:", path)
		fmt.Fprintln(stdout(runtime), "activeProfile:", valueOrDash(file.ActiveProfile))
		fmt.Fprintln(stdout(runtime), "theme:", valueOrDash(firstNonEmpty(file.Theme, "dark")))
		fmt.Fprintf(stdout(runtime), "defaultLimit: %d\n", firstNonZero(file.DefaultLimit, config.DefaultLimit))
		names := file.ProfileNames()
		if len(names) == 0 {
			fmt.Fprintln(stdout(runtime), "profiles: none")
			return nil
		}
		fmt.Fprintln(stdout(runtime), "profiles:")
		for _, name := range names {
			profile := file.Profiles[name]
			fmt.Fprintf(stdout(runtime), "  %s: url=%s clientId=%s secret=%s token=%s\n", name, profile.URL, valueOrDash(profile.ClientID), config.SecretSource(profile), config.OperatorTokenSource(profile))
		}
		return nil

	case "set":
		if len(args) != 2 {
			return &usageError{"invalid arguments; expected: config set <key> <value>"}
		}
		key, value := args[0], args[1]
		if err := setConfigValue(file, key, value); err != nil {
			return err
		}
		if err := config.Save(path, file); err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(stdout(runtime), map[string]any{"ok": true, "key": key})
		}
		fmt.Fprintln(stdout(runtime), "config set:", key)
		return nil
	}
	return &usageError{"unknown config action; expected init, list, use, set, or show"}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func firstNonZero(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func setConfigValue(file *config.File, key, value string) error {
	switch key {
	case "activeProfile", "active-profile":
		if _, ok := file.Profiles[value]; !ok {
			return fmt.Errorf("profile %q not found", value)
		}
		file.ActiveProfile = value
		return nil
	case "theme":
		if value != "dark" && value != "light" {
			return fmt.Errorf("theme must be dark or light")
		}
		file.Theme = value
		return nil
	case "defaultLimit", "default-limit":
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > config.MaxLimit {
			return fmt.Errorf("defaultLimit must be between 1 and %d", config.MaxLimit)
		}
		file.DefaultLimit = limit
		return nil
	}

	profileName := file.ActiveProfile
	field := key
	if strings.HasPrefix(key, "profile.") {
		parts := strings.Split(key, ".")
		if len(parts) != 3 {
			return fmt.Errorf("invalid profile key; expected profile.<name>.<field>")
		}
		profileName, field = parts[1], parts[2]
	}
	if profileName == "" {
		return fmt.Errorf("no active profile; use profile.<name>.%s or config use first", field)
	}
	profile, ok := file.Profiles[profileName]
	if !ok {
		return fmt.Errorf("profile %q not found", profileName)
	}
	switch field {
	case "url":
		normalized, err := config.NormalizeURL(value)
		if err != nil {
			return err
		}
		profile.URL = normalized
	case "clientId", "client-id":
		profile.ClientID = value
	case "clientSecretEnv", "client-secret-env":
		profile.ClientSecretEnv = value
		profile.ClientSecret = ""
	case "clientSecret", "client-secret":
		profile.ClientSecret = value
		profile.ClientSecretEnv = ""
	case "operatorTokenEnv", "operator-token-env":
		profile.OperatorTokenEnv = value
		profile.OperatorToken = ""
	case "operatorToken", "operator-token":
		profile.OperatorToken = value
		profile.OperatorTokenEnv = ""
	case "theme":
		if value != "dark" && value != "light" {
			return fmt.Errorf("theme must be dark or light")
		}
		profile.Theme = value
	case "defaultLimit", "default-limit":
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > config.MaxLimit {
			return fmt.Errorf("defaultLimit must be between 1 and %d", config.MaxLimit)
		}
		profile.DefaultLimit = limit
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	file.Profiles[profileName] = profile
	return nil
}
