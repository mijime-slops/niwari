package cli

import (
	"fmt"
	"net/http"
	"net/url"
)

func cmdApprovals(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return approvalListCommand(client, opts, jsonMode)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		if _, err := wantPositionals(rest, 0, "approvals list"); err != nil {
			return err
		}
		return approvalListCommand(client, opts, jsonMode)
	case "approve", "reject":
		ids, err := wantPositionals(rest, 1, "approvals "+sub)
		if err != nil {
			return err
		}
		return approvalDecideCommand(client, opts, jsonMode, ids[0], sub == "approve")
	default:
		return &usageError{message: fmt.Sprintf("unknown approvals subcommand %q", sub)}
	}
}

func approvalListCommand(client *apiClient, opts Options, jsonMode bool) error {
	var list approvalListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/api/approvals", nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Approvals) == 0 {
		return writeString(opts.Stdout, "No pending approvals.\n")
	}
	rows := make([][]string, 0, len(list.Approvals))
	for _, approval := range list.Approvals {
		user := approval.Username
		if user == "" {
			user = approval.UserID
		}
		rows = append(rows, []string{
			approval.ID, user, approval.Secret, approval.Host, approval.Method,
			approval.Path, approval.Kind, humanTime(approval.RequestedAt), humanTime(approval.ExpiresAt),
		})
	}
	return writeTable(opts.Stdout,
		[]string{"ID", "USER", "SECRET", "HOST", "METHOD", "PATH", "KIND", "REQUESTED", "EXPIRES"}, rows)
}

func approvalDecideCommand(client *apiClient, opts Options, jsonMode bool, id string, approve bool) error {
	action := "reject"
	if approve {
		action = "approve"
	}
	var result approvalDecisionResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPost, "/niwari/api/approvals/"+url.PathEscape(id)+"/"+action, nil, "", &result); done || err != nil {
		return err
	}
	verb := "Rejected"
	if result.Approved {
		verb = "Approved"
	}
	return writeString(opts.Stdout, verb+" approval "+textCell(result.ID)+".\n")
}

// ---------- API tokens ----------
