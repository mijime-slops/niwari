package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func tokenUserQuery(user string) string {
	user = strings.TrimSpace(user)
	if user == "" {
		return ""
	}
	return "?user=" + url.QueryEscape(user)
}

func cmdToken(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "token requires a subcommand: list, create, revoke, rm"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		return cmdTokenList(client, opts, jsonMode, rest)
	case "create":
		return cmdTokenCreate(client, opts, jsonMode, rest)
	case "revoke":
		return cmdTokenRevoke(client, opts, jsonMode, rest)
	case "rm", "delete":
		return cmdTokenDelete(client, opts, jsonMode, rest)
	default:
		return &usageError{message: fmt.Sprintf("unknown token subcommand %q", sub)}
	}
}

func cmdTokenList(client *apiClient, opts Options, jsonMode bool, rest []string) error {
	positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
	if err != nil {
		return err
	}
	if len(positionals) != 0 {
		return &usageError{message: fmt.Sprintf("token list expects 0 argument(s), got %d", len(positionals))}
	}
	return tokenListCommand(client, opts, jsonMode, flags["user"])
}

func cmdTokenCreate(client *apiClient, opts Options, jsonMode bool, rest []string) error {
	positionals, flags, err := parseCommandArgs(rest, map[string]string{
		"--user": "user", "--expiry": "expiry", "--name": "name",
	})
	if err != nil {
		return err
	}
	if len(positionals) > 1 {
		return &usageError{message: fmt.Sprintf("token create expects at most 1 argument, got %d", len(positionals))}
	}
	name := strings.TrimSpace(flags["name"])
	if len(positionals) == 1 {
		if name != "" {
			return &usageError{message: "token create takes a name either as an argument or --name, not both"}
		}
		name = strings.TrimSpace(positionals[0])
	}
	if name == "" {
		name = "cli"
	}
	return tokenCreateCommand(client, opts, jsonMode, name, flags["expiry"], flags["user"])
}

func cmdTokenRevoke(client *apiClient, opts Options, jsonMode bool, rest []string) error {
	positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: fmt.Sprintf("token revoke expects 1 argument(s), got %d", len(positionals))}
	}
	return tokenRevokeCommand(client, opts, jsonMode, positionals[0], flags["user"])
}

func cmdTokenDelete(client *apiClient, opts Options, jsonMode bool, rest []string) error {
	positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: fmt.Sprintf("token rm expects 1 argument(s), got %d", len(positionals))}
	}
	return tokenDeleteCommand(client, opts, jsonMode, positionals[0], flags["user"])
}

func tokenListCommand(client *apiClient, opts Options, jsonMode bool, user string) error {
	var list tokenListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/api/tokens"+tokenUserQuery(user), nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Tokens) == 0 {
		return writeString(opts.Stdout, "No API tokens.\n")
	}
	rows := make([][]string, 0, len(list.Tokens))
	for _, token := range list.Tokens {
		issuer := token.IssuedBy
		if issuer == "" {
			issuer = "-"
		}
		if token.IssuedByAdmin {
			issuer += " (admin)"
		}
		expires := "never"
		remaining := "-"
		if token.ExpiresAt > 0 {
			expires = humanTime(token.ExpiresAt)
			if token.Status == "expired" || token.Expired {
				remaining = "expired"
			} else {
				remaining = fmt.Sprintf("%dd", token.RemainingDays)
			}
		}
		rows = append(rows, []string{
			token.ID, token.Name, token.Status, issuer, expires, remaining,
		})
	}
	return writeTable(opts.Stdout,
		[]string{"ID", "NAME", "STATUS", "ISSUED BY", "EXPIRES", "REMAINING"}, rows)
}

func tokenCreateCommand(client *apiClient, opts Options, jsonMode bool, name, expiry, user string) error {
	payload := map[string]string{"name": name}
	if expiry = strings.TrimSpace(expiry); expiry != "" {
		payload["expiry"] = expiry
	}
	body, err := jsonBody(payload)
	if err != nil {
		return err
	}
	var result tokenCreateResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPost, "/niwari/api/tokens"+tokenUserQuery(user), body, "application/json", &result); done || err != nil {
		return err
	}
	issuer := "owner"
	if result.IssuedByAdmin {
		issuer = "admin " + textCell(result.IssuedBy)
	}
	expires := "never"
	if result.ExpiresAt > 0 {
		expires = fmt.Sprintf("%s (%d days remaining)", humanTime(result.ExpiresAt), result.RemainingDays)
	}
	message := fmt.Sprintf("Issued API token %s for %s (%s).\nExpires: %s\nToken: %s\nStore it now; it will not be shown again.\n",
		textCell(result.Name), textCell(result.Username), issuer, expires, result.Token)
	return writeString(opts.Stdout, message)
}

func tokenRevokeCommand(client *apiClient, opts Options, jsonMode bool, id, user string) error {
	var result tokenMutationResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPost, "/niwari/api/tokens/"+url.PathEscape(id)+"/revoke"+tokenUserQuery(user), nil, "", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, "Revoked API token "+textCell(result.ID)+" ("+textCell(result.Name)+").\n")
}

func tokenDeleteCommand(client *apiClient, opts Options, jsonMode bool, id, user string) error {
	var result tokenMutationResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodDelete, "/niwari/api/tokens/"+url.PathEscape(id)+tokenUserQuery(user), nil, "", &result); done || err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted API token "+textCell(result.ID)+" ("+textCell(result.Name)+").\n")
}
