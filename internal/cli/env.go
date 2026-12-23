package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func cmdEnv(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "env requires a subcommand: list, set, rm"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		if _, err := wantPositionals(rest, 0, "env list"); err != nil {
			return err
		}
		return envListCommand(client, opts, jsonMode)
	case "set":
		// Values may start with "-", so accept the two positionals directly
		// instead of treating a leading dash in the value as a flag.
		if len(rest) != 2 {
			return &usageError{message: "env set expects <key> <value>"}
		}
		if strings.HasPrefix(rest[0], "-") {
			return &usageError{message: fmt.Sprintf("unknown flag %q", rest[0])}
		}
		return envSetCommand(client, opts, jsonMode, rest[0], rest[1])
	case "rm":
		keys, err := wantPositionals(rest, 1, "env rm")
		if err != nil {
			return err
		}
		return envRmCommand(client, opts, jsonMode, keys[0])
	default:
		return &usageError{message: fmt.Sprintf("unknown env subcommand %q", sub)}
	}
}

func envListCommand(client *apiClient, opts Options, jsonMode bool) error {
	var list envListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/api/env", nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Env) == 0 {
		return writeString(opts.Stdout, "No environment variables.\n")
	}
	rows := make([][]string, 0, len(list.Env))
	for _, item := range list.Env {
		rows = append(rows, []string{item.Key, item.Value, humanTime(item.UpdatedAt)})
	}
	return writeTable(opts.Stdout, []string{"KEY", "VALUE", "UPDATED"}, rows)
}

func envSetCommand(client *apiClient, opts Options, jsonMode bool, key, value string) error {
	body, err := jsonBody(map[string]string{"value": value})
	if err != nil {
		return err
	}
	var result envSetResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPut, "/niwari/api/env/"+url.PathEscape(key), body, "application/json", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, "Set "+textCell(result.Key)+"="+textCell(result.Value)+".\n")
}

func envRmCommand(client *apiClient, opts Options, jsonMode bool, key string) error {
	var result struct {
		Key     string `json:"key"`
		Deleted bool   `json:"deleted"`
	}
	if done, err := client.callJSON(opts, jsonMode, http.MethodDelete, "/niwari/api/env/"+url.PathEscape(key), nil, "", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted environment variable "+textCell(result.Key)+".\n")
}

// ---------- secret-proxy approvals ----------
