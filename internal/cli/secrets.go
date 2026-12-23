package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func cmdSecret(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "secret requires a subcommand: list, set, rm"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		if _, err := wantPositionals(rest, 0, "secret list"); err != nil {
			return err
		}
		return secretListCommand(client, opts, jsonMode)
	case "set":
		return secretSetCommand(client, opts, jsonMode, rest)
	case "rm":
		names, err := wantPositionals(rest, 1, "secret rm")
		if err != nil {
			return err
		}
		return secretRmCommand(client, opts, jsonMode, names[0])
	default:
		return &usageError{message: fmt.Sprintf("unknown secret subcommand %q", sub)}
	}
}

func secretListCommand(client *apiClient, opts Options, jsonMode bool) error {
	var list secretListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/api/secrets", nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Secrets) == 0 {
		return writeString(opts.Stdout, "No secrets.\n")
	}
	rows := make([][]string, 0, len(list.Secrets))
	for _, secret := range list.Secrets {
		status := "active"
		if secret.Disabled {
			status = "disabled"
		}
		registeredBy := secret.RegisteredByName
		if registeredBy == "" {
			registeredBy = "-"
		}
		if secret.RegisteredByAdmin {
			registeredBy += " (admin)"
		}
		rows = append(rows, []string{
			secret.Name, secret.Kind, status, registeredBy, humanTime(secret.UpdatedAt),
		})
	}
	return writeTable(opts.Stdout,
		[]string{"NAME", "KIND", "STATUS", "REGISTERED BY", "UPDATED"}, rows)
}

func secretSetCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, _, err := parseCommandArgs(args, nil)
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		if len(positionals) > 1 {
			return &usageError{message: "secret set reads the value from stdin only; do not pass it as an argument"}
		}
		return &usageError{message: "secret set expects <name>"}
	}
	// Maximum valid secret is 16384 bytes, plus one CRLF line ending that
	// users routinely produce with echo. Read one extra byte so an oversized
	// value is rejected instead of silently truncated.
	const maxSecretRaw = 16384 + 2
	raw, err := io.ReadAll(io.LimitReader(opts.Stdin, maxSecretRaw+1))
	if err != nil {
		return err
	}
	if len(raw) > maxSecretRaw {
		return fmt.Errorf("secret value is too long")
	}
	value := string(raw)
	if strings.HasSuffix(value, "\r\n") {
		value = value[:len(value)-2]
	} else if strings.HasSuffix(value, "\n") {
		value = value[:len(value)-1]
	}
	body, err := jsonBody(map[string]string{"value": value})
	if err != nil {
		return err
	}
	var result secretSetResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPut, "/niwari/api/secrets/"+url.PathEscape(positionals[0]), body, "application/json", &result); done || err != nil {
		return err
	}
	message := "Saved secret " + textCell(result.Name) + "."
	if result.Overwritten {
		message += " (overwritten)"
	}
	return writeString(opts.Stdout, message+"\n")
}

func secretRmCommand(client *apiClient, opts Options, jsonMode bool, name string) error {
	var result struct {
		Name    string `json:"name"`
		Deleted bool   `json:"deleted"`
	}
	if done, err := client.callJSON(opts, jsonMode, http.MethodDelete, "/niwari/api/secrets/"+url.PathEscape(name), nil, "", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted secret "+textCell(result.Name)+".\n")
}

// ---------- initial environment ----------
