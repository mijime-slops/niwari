package cli

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func cmdDeploy(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "deploy requires a subcommand: request, list, show, approve, reject"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "request":
		return deployRequestCommand(client, opts, jsonMode, rest)
	case "list":
		if _, err := wantPositionals(rest, 0, "deploy list"); err != nil {
			return err
		}
		return deployListCommand(client, opts, jsonMode)
	case "show":
		ids, err := wantPositionals(rest, 1, "deploy show")
		if err != nil {
			return err
		}
		return deployShowCommand(client, opts, jsonMode, ids[0])
	case "approve":
		ids, err := wantPositionals(rest, 1, "deploy approve")
		if err != nil {
			return err
		}
		return deployDecideCommand(client, opts, jsonMode, ids[0], true)
	case "reject":
		ids, err := wantPositionals(rest, 1, "deploy reject")
		if err != nil {
			return err
		}
		return deployDecideCommand(client, opts, jsonMode, ids[0], false)
	default:
		return &usageError{message: fmt.Sprintf("unknown deploy subcommand %q", sub)}
	}
}

func deployRequestCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, flags, err := parseCommandArgs(args, map[string]string{"--reason": "reason"})
	if err != nil {
		return err
	}
	if len(positionals) != 2 {
		return &usageError{message: "deploy request expects <service> <branch>"}
	}
	body, err := jsonBody(map[string]string{
		"service": positionals[0],
		"branch":  positionals[1],
		"reason":  flags["reason"],
	})
	if err != nil {
		return err
	}
	var req deployRequest
	if done, err := client.callJSON(opts, jsonMode, http.MethodPost, "/niwari/home/deploy/requests", body, "application/json", &req); done || err != nil {
		return err
	}
	lines := []string{
		"Created deploy request " + textCell(req.ID),
		"Service: " + textCell(req.Service),
		"Branch:  " + textCell(req.Branch),
		"Status:  " + textCell(req.Status),
	}
	if req.Reason != "" {
		lines = append(lines, "Reason:  "+textCell(req.Reason))
	}
	return writeString(opts.Stdout, strings.Join(lines, "\n")+"\n")
}

func deployListCommand(client *apiClient, opts Options, jsonMode bool) error {
	var list deployListResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/deploy/api/requests", nil, "", &list); done || err != nil {
		return err
	}
	if len(list.Requests) == 0 {
		return writeString(opts.Stdout, "No deploy requests.\n")
	}
	rows := make([][]string, 0, len(list.Requests))
	for _, req := range list.Requests {
		requester := req.RequesterName
		if requester == "" {
			requester = req.RequesterID
		}
		rows = append(rows, []string{
			req.ID, req.Status, req.Service, req.Branch, requester, humanTime(req.CreatedAt), req.Reason,
		})
	}
	return writeTable(opts.Stdout,
		[]string{"ID", "STATUS", "SERVICE", "BRANCH", "REQUESTER", "CREATED", "REASON"}, rows)
}

func deployShowCommand(client *apiClient, opts Options, jsonMode bool, id string) error {
	var detail deployApproveResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/deploy/api/requests/"+url.PathEscape(id), nil, "", &detail); done || err != nil {
		return err
	}
	req := detail.Request
	requester := req.RequesterName
	if requester == "" {
		requester = req.RequesterID
	}
	lines := []string{
		"ID:        " + textCell(req.ID),
		"Status:    " + textCell(req.Status),
		"Service:   " + textCell(req.Service),
		"Branch:    " + textCell(req.Branch),
		"Requester: " + textCell(requester),
		"Reason:    " + textCell(req.Reason),
		"Created:   " + humanTime(req.CreatedAt),
	}
	if req.JobID != "" {
		lines = append(lines, "Job ID:    "+textCell(req.JobID))
	}
	if req.DecidedAt != 0 {
		decider := req.DecidedByName
		if decider == "" {
			decider = req.DecidedBy
		}
		lines = append(lines, "Decided:   "+textCell(decider)+" at "+humanTime(req.DecidedAt))
	}
	if detail.Job != nil {
		job := detail.Job
		lines = append(lines,
			"Job:       "+textCell(job.ID)+" ("+textCell(job.Status)+")",
			"Operation: "+textCell(job.Operation),
			"Actor:     "+textCell(job.Actor),
		)
		if job.Step != "" {
			lines = append(lines, "Step:      "+textCell(job.Step))
		}
		if job.Error != "" {
			lines = append(lines, "Error:     "+textCell(job.Error))
		}
	}
	return writeString(opts.Stdout, strings.Join(lines, "\n")+"\n")
}

func deployDecideCommand(client *apiClient, opts Options, jsonMode bool, id string, approve bool) error {
	action := "reject"
	if approve {
		action = "approve"
	}
	path := "/niwari/admin/deploy/requests/" + url.PathEscape(id) + "/" + action
	if !approve {
		var req deployRequest
		if done, err := client.callJSON(opts, jsonMode, http.MethodPost, path, nil, "", &req); done || err != nil {
			return err
		}
		return writeString(opts.Stdout, "Rejected deploy request "+textCell(req.ID)+".\n")
	}
	var result deployApproveResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodPost, path, nil, "", &result); done || err != nil {
		return err
	}
	line := "Approved deploy request " + textCell(result.Request.ID) + "."
	if result.Job != nil {
		line += " Job " + textCell(result.Job.ID) + " (" + textCell(result.Job.Status) + ")."
	}
	return writeString(opts.Stdout, line+"\n")
}

// ---------- transfer ----------
