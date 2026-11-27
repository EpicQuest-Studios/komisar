// Package cli implements komisarctl's scriptable command-line interface and
// launches the interactive terminal UI when appropriate.
package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/config"
	"github.com/EpicQuest-Studios/komisar/apps/cli/internal/ui"
)

const version = "0.1.0"

const usage = `komisarctl — operate and inspect a Komisar deployment

Usage:
  komisarctl                         open the interactive TUI when attached to a TTY
  komisarctl tui                     open the interactive TUI

System and discovery:
  komisarctl status
  komisarctl stats
  komisarctl discovery
  komisarctl jwks
  komisarctl metrics

Users:
  komisarctl users list [--limit n] [--cursor cursor] [--sort created_at|username|email] [--order asc|desc] [--status status] [--q query]
  komisarctl users resolve <user>
  komisarctl users get <sub>
  komisarctl users credentials <user>
  komisarctl users revoke-credential <user> <credentialId>
  komisarctl users set-password <user> --password <password> [--username <username>]
  komisarctl users verify-email --sub <sub> [--email <email>]
  komisarctl users erase <user>

Account (end-user self-service, authenticated by the user's id_token):
  komisarctl account credentials --id-token <token>
  komisarctl account revoke <credentialId> --id-token <token>
  komisarctl account rotate-recovery-codes --id-token <token>
  komisarctl account delete --id-token <token>

Roles:
  komisarctl roles list [--limit n] [--cursor cursor] [--sort name|created_at] [--order asc|desc] [--q query]
  komisarctl roles create <role> [--description text]
  komisarctl roles delete <role>
  komisarctl roles assign <role> <user>
  komisarctl roles revoke <role> <user>
  komisarctl roles user <user>

Groups:
  komisarctl groups list [--limit n] [--cursor cursor] [--sort name|created_at] [--order asc|desc] [--q query]
  komisarctl groups create <group> [--description text]
  komisarctl groups delete <group>
  komisarctl groups roles <group>
  komisarctl groups add-role <group> <role>
  komisarctl groups remove-role <group> <role>
  komisarctl groups add-user <group> <user>
  komisarctl groups remove-user <group> <user>
  komisarctl groups user <user>

Invites and audit:
  komisarctl invites list [--limit n] [--cursor cursor] [--sort created_at|expires_at] [--order asc|desc] [--status active|expired|consumed]
  komisarctl invites create [--label text] [--expires-in seconds]
  komisarctl invites revoke <inviteId>
  komisarctl audit list [--limit n] [--cursor cursor] [--action action] [--actor actor] [--target target] [--from epoch-ms] [--to epoch-ms] [--order asc|desc]

Configuration:
  komisarctl config init [--name local] [--url URL] [--client-id id] [--client-secret-env ENV] [--operator-token-env ENV]
  komisarctl config list
  komisarctl config use <profile>
  komisarctl config set <key> <value>
  komisarctl config show

Global options:
  --profile name          use a named configuration profile
  --url URL               API base URL (default http://localhost:3000)
  --client-id id          relying-party client id (users set-password/verify-email only)
  --client-secret key     relying-party client secret (never printed)
  --operator-token token  operator bearer token for the management API (never printed)
  --id-token token        end-user id_token for account self-service commands (never printed)
  --json                  print machine-readable JSON
  -h, --help              print this help
  --version               print version

Environment:
  KOMISAR_URL, KOMISAR_CLIENT_ID, KOMISAR_CLIENT_SECRET, KOMISAR_OPERATOR_TOKEN
  KOMISAR_PROFILE, KOMISAR_THEME, KOMISAR_DEFAULT_LIMIT, KOMISAR_CONFIG
  KOMISAR_ID_TOKEN, KOMISAR_USER_PASSWORD
  Generic fallbacks: CLIENT_ID, CLIENT_SECRET, OPERATOR_TOKEN

The operator token authorizes the management surface (/v1/users, /v1/roles,
/v1/groups, /v1/invites, /v1/audit, /v1/stats, /metrics). The RP client
credentials remain in use for "users set-password"
(POST /v1/inline/password/set) and "users verify-email"
(POST /v1/inline/email/verify/start). "account" commands authenticate with the
end user's id_token (--id-token or KOMISAR_ID_TOKEN) instead.

User identifiers may be a pairwise sub, username, or verified email address.
`

// Runtime supplies IO and replaceable dependencies. Tests use it to inject
// httptest-backed clients and isolated XDG configuration paths.
type Runtime struct {
	Stdout     io.Writer
	Stderr     io.Writer
	Stdin      io.Reader
	Env        func(string) string
	ConfigPath string
	IsTTY      func() bool
	NewClient  func(config.Resolved) (client.OperatorAPI, error)
	LaunchTUI  func(context.Context, config.Resolved, *config.File, string) error
}

type usageError struct{ message string }

func (e *usageError) Error() string { return e.message }

type parsedArgs struct {
	positionals []string
	values      map[string]string
	bools       map[string]bool
}

var valueFlags = map[string]bool{
	"url":                true,
	"client-id":          true,
	"client-secret":      true,
	"operator-token":     true,
	"operator-token-env": true,
	"profile":            true,
	"theme":              true,
	"default-limit":      true,
	"description":        true,
	"limit":              true,
	"cursor":             true,
	"sort":               true,
	"order":              true,
	"q":                  true,
	"status":             true,
	"label":              true,
	"expires-in":         true,
	"action":             true,
	"actor":              true,
	"target":             true,
	"from":               true,
	"to":                 true,
	"username":           true,
	"password":           true,
	"name":               true,
	"client-secret-env":  true,
	"sub":                true,
	"email":              true,
	"id-token":           true,
}

var boolFlags = map[string]bool{
	"json":    true,
	"help":    true,
	"version": true,
}

func parse(argv []string) (parsedArgs, error) {
	out := parsedArgs{values: map[string]string{}, bools: map[string]bool{}}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			out.positionals = append(out.positionals, argv[i+1:]...)
			break
		}
		if arg == "-h" {
			out.bools["help"] = true
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			out.positionals = append(out.positionals, arg)
			continue
		}
		nameValue := strings.TrimPrefix(arg, "--")
		name, value, hasValue := nameValue, "", false
		if idx := strings.IndexByte(nameValue, '='); idx >= 0 {
			name, value, hasValue = nameValue[:idx], nameValue[idx+1:], true
		}
		if boolFlags[name] {
			if hasValue {
				return out, &usageError{"--" + name + " does not accept a value"}
			}
			out.bools[name] = true
			continue
		}
		if !valueFlags[name] {
			return out, &usageError{"unknown flag --" + name}
		}
		if !hasValue {
			if i+1 >= len(argv) {
				return out, &usageError{"missing value for --" + name}
			}
			i++
			value = argv[i]
		}
		if value == "" {
			return out, &usageError{"missing value for --" + name}
		}
		out.values[name] = value
	}
	return out, nil
}

func envOrDefault(runtime *Runtime) func(string) string {
	if runtime != nil && runtime.Env != nil {
		return runtime.Env
	}
	return os.Getenv
}

func stdout(runtime *Runtime) io.Writer {
	if runtime != nil && runtime.Stdout != nil {
		return runtime.Stdout
	}
	return os.Stdout
}

func stderr(runtime *Runtime) io.Writer {
	if runtime != nil && runtime.Stderr != nil {
		return runtime.Stderr
	}
	return os.Stderr
}

func stdin(runtime *Runtime) io.Reader {
	if runtime != nil && runtime.Stdin != nil {
		return runtime.Stdin
	}
	return os.Stdin
}

func configPath(runtime *Runtime, getenv func(string) string) (string, error) {
	if runtime != nil && runtime.ConfigPath != "" {
		return runtime.ConfigPath, nil
	}
	if override := getenv("KOMISAR_CONFIG"); override != "" {
		return override, nil
	}
	return config.DefaultPath()
}

func isTerminalFile(file *os.File) bool {
	if file == nil {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func isTTY(runtime *Runtime) bool {
	if runtime != nil && runtime.IsTTY != nil {
		return runtime.IsTTY()
	}
	in, inOK := stdin(runtime).(*os.File)
	out, outOK := stdout(runtime).(*os.File)
	return inOK && outOK && isTerminalFile(in) && isTerminalFile(out)
}

func newClient(runtime *Runtime) func(config.Resolved) (client.OperatorAPI, error) {
	if runtime != nil && runtime.NewClient != nil {
		return runtime.NewClient
	}
	return func(resolved config.Resolved) (client.OperatorAPI, error) {
		return client.New(resolved.URL, resolved.ClientID, resolved.ClientSecret, resolved.OperatorToken)
	}
}

func defaultLaunchTUI(ctx context.Context, runtime *Runtime) func(context.Context, config.Resolved, *config.File, string) error {
	if runtime != nil && runtime.LaunchTUI != nil {
		return runtime.LaunchTUI
	}
	factory := newClient(runtime)
	getenv := envOrDefault(runtime)
	return func(ctx context.Context, resolved config.Resolved, file *config.File, path string) error {
		api, err := factory(resolved)
		if err != nil {
			return err
		}
		model := ui.New(api, resolved, file, path, factory, getenv)
		program := tea.NewProgram(model)
		final, err := program.Run()
		if err != nil {
			return err
		}
		if finalModel, ok := final.(ui.Model); ok && finalModel.QuitNotice() != "" {
			return errors.New(finalModel.QuitNotice())
		}
		return nil
	}
}

func flagsFromParsed(parsed parsedArgs) config.Flags {
	flags := config.Flags{
		URL:           parsed.values["url"],
		ClientID:      parsed.values["client-id"],
		ClientSecret:  parsed.values["client-secret"],
		OperatorToken: parsed.values["operator-token"],
		Profile:       parsed.values["profile"],
		Theme:         parsed.values["theme"],
	}
	if raw := parsed.values["default-limit"]; raw != "" {
		parsedLimit, err := strconv.Atoi(raw)
		if err != nil {
			parsedLimit = -1
		}
		flags.DefaultLimit = parsedLimit
		flags.DefaultLimitIsSet = true
	}
	return flags
}

func resolveConfig(runtime *Runtime, parsed parsedArgs) (*config.File, config.Resolved, string, error) {
	getenv := envOrDefault(runtime)
	path, err := configPath(runtime, getenv)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	file, err := config.Load(path)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	resolved, err := config.Resolve(file, flagsFromParsed(parsed), getenv)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	return file, resolved, path, nil
}

func launchTUI(ctx context.Context, runtime *Runtime, parsed parsedArgs) error {
	file, resolved, path, err := resolveConfig(runtime, parsed)
	if err != nil {
		return err
	}
	return defaultLaunchTUI(ctx, runtime)(ctx, resolved, file, path)
}

func writeJSON(w io.Writer, payload any) error {
	data, err := jsonMarshalIndent(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}

func jsonMarshalIndent(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

func writeHuman(w io.Writer, text string) {
	fmt.Fprintln(w, text)
}

func redact(text, clientID string, secrets ...string) string {
	if text == "" {
		return text
	}
	out := text
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		encodedSecret := url.QueryEscape(secret)
		variants := []string{
			secret,
			encodedSecret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.StdEncoding.EncodeToString([]byte(clientID + ":" + secret)),
			base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + encodedSecret)),
		}
		for _, variant := range variants {
			if variant != "" {
				out = strings.ReplaceAll(out, variant, "<redacted>")
			}
		}
	}
	return out
}

// Run executes one CLI invocation and returns the process exit status.
func Run(ctx context.Context, argv []string, runtime *Runtime) int {
	parsed, err := parse(argv)
	if err != nil {
		fmt.Fprint(stderr(runtime), usage)
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	if parsed.bools["help"] {
		fmt.Fprint(stdout(runtime), usage)
		return 0
	}
	if parsed.bools["version"] {
		fmt.Fprintln(stdout(runtime), "komisarctl", version)
		return 0
	}

	if len(parsed.positionals) == 0 {
		if isTTY(runtime) {
			if err := launchTUI(ctx, runtime, parsed); err != nil {
				fmt.Fprintln(stderr(runtime), "error:", err)
				return 1
			}
			return 0
		}
		fmt.Fprint(stdout(runtime), usage)
		return 0
	}
	if parsed.positionals[0] == "tui" {
		if len(parsed.positionals) != 1 {
			fmt.Fprintln(stderr(runtime), "error: tui does not accept arguments")
			return 2
		}
		if err := launchTUI(ctx, runtime, parsed); err != nil {
			fmt.Fprintln(stderr(runtime), "error:", err)
			return 1
		}
		return 0
	}

	// config commands manipulate the redacted profile file without requiring a
	// client secret or a reachable API.
	if parsed.positionals[0] == "config" {
		if err := runConfigCommand(ctx, runtime, parsed); err != nil {
			var usageErr *usageError
			if errors.As(err, &usageErr) {
				fmt.Fprint(stderr(runtime), usage)
				fmt.Fprintln(stderr(runtime), "error:", err)
				return 2
			}
			fmt.Fprintln(stderr(runtime), "error:", err)
			return 1
		}
		return 0
	}

	_, resolved, _, err := resolveConfig(runtime, parsed)
	if err != nil {
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	api, err := newClient(runtime)(resolved)
	if err != nil {
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	resource := parsed.positionals[0]
	publicResource := resource == "discovery" || resource == "jwks"
	// `users set-password` and `users verify-email` authenticate with the RP
	// client credentials (/v1/inline/password/set and /v1/inline/email/verify/
	// start) and do not call an operator endpoint.
	needsRpClient := resource == "users" && len(parsed.positionals) > 1 &&
		(parsed.positionals[1] == "set-password" || parsed.positionals[1] == "verify-email")
	// `account` commands authenticate with the end user's id_token, which is
	// validated inside accountCommand to keep the missing-token error a usage error.
	selfService := resource == "account"
	if !publicResource && !needsRpClient && !selfService && resolved.OperatorToken == "" {
		fmt.Fprintln(stderr(runtime), "error: missing operator token; configure a profile or use --operator-token / KOMISAR_OPERATOR_TOKEN")
		return 2
	}
	if needsRpClient && (resolved.ClientID == "" || resolved.ClientSecret == "") {
		fmt.Fprintln(stderr(runtime), "error: missing client credentials; users set-password and users verify-email use RP client auth — configure a profile or use --client-id/--client-secret")
		return 2
	}
	if parsed.values["limit"] == "" {
		parsed.values["limit"] = strconv.Itoa(resolved.DefaultLimit)
	}
	secretValues := []string{resolved.ClientSecret, resolved.OperatorToken, parsed.values["id-token"], envOrDefault(runtime)("KOMISAR_ID_TOKEN")}
	result, err := execute(ctx, api, parsed, envOrDefault(runtime))
	if err != nil {
		var usageErr *usageError
		if errors.As(err, &usageErr) {
			fmt.Fprint(stderr(runtime), usage)
			fmt.Fprintln(stderr(runtime), "error:", redact(err.Error(), resolved.ClientID, secretValues...))
			return 2
		}
		fmt.Fprintln(stderr(runtime), "error:", redact(err.Error(), resolved.ClientID, secretValues...))
		return 1
	}
	if parsed.bools["json"] {
		if err := writeJSON(stdout(runtime), result.payload); err != nil {
			fmt.Fprintln(stderr(runtime), "error:", err)
			return 1
		}
	} else {
		writeHuman(stdout(runtime), result.human)
	}
	return 0
}
