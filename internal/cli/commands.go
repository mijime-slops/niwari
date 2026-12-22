package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// ---------- Shared response shapes ----------

type statusResponse struct {
	URL           string   `json:"url"`
	Auth          string   `json:"auth"`
	DeployEnabled bool     `json:"deploy_enabled"`
	User          userInfo `json:"user"`
	Permissions   []string `json:"permissions"`
}

type userInfo struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Role     string   `json:"role"`
	Roles    []string `json:"roles"`
}

type deployRequest struct {
	ID            string `json:"id"`
	RequesterID   string `json:"requester_id"`
	RequesterName string `json:"requester_name"`
	Service       string `json:"service"`
	Branch        string `json:"branch"`
	Reason        string `json:"reason"`
	Status        string `json:"status"`
	JobID         string `json:"job_id"`
	DecidedBy     string `json:"decided_by"`
	DecidedByName string `json:"decided_by_name"`
	DecidedAt     int64  `json:"decided_at"`
	CreatedAt     int64  `json:"created_at"`
}

type deployJob struct {
	ID         string `json:"id"`
	Operation  string `json:"operation"`
	Service    string `json:"service"`
	Branch     string `json:"branch"`
	Actor      string `json:"actor"`
	Status     string `json:"status"`
	Step       string `json:"step"`
	Error      string `json:"error"`
	CreatedAt  int64  `json:"created_at"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}

type deployListResponse struct {
	Requests []deployRequest `json:"requests"`
}

type deployApproveResponse struct {
	Request deployRequest `json:"request"`
	Job     *deployJob    `json:"job"`
}

type transferFile struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt int64  `json:"modified_at"`
}

type transferMutation struct {
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
}

type transferListResponse struct {
	InstanceID string         `json:"instance_id"`
	Files      []transferFile `json:"files"`
}

type secretRow struct {
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	RegisteredByName  string `json:"registered_by_name"`
	RegisteredByAdmin bool   `json:"registered_by_admin"`
	Disabled          bool   `json:"disabled"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

type secretListResponse struct {
	Secrets []secretRow `json:"secrets"`
}

type secretSetResponse struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Overwritten bool   `json:"overwritten"`
}

type envVar struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	UpdatedAt int64  `json:"updated_at"`
}

type envListResponse struct {
	Env []envVar `json:"env"`
}

type envSetResponse struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type approvalRow struct {
	ID          string `json:"id"`
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	Secret      string `json:"secret"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type approvalListResponse struct {
	Approvals []approvalRow `json:"approvals"`
}

type approvalDecisionResponse struct {
	ID       string `json:"id"`
	Approved bool   `json:"approved"`
}

type tokenRow struct {
	ID            string `json:"id"`
	UserID        string `json:"user_id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	IssuedBy      string `json:"issued_by"`
	IssuedByAdmin bool   `json:"issued_by_admin"`
	CreatedAt     int64  `json:"created_at"`
	LastUsedAt    int64  `json:"last_used_at"`
	RevokedAt     int64  `json:"revoked_at"`
	ExpiresAt     int64  `json:"expires_at"`
	RemainingDays int    `json:"remaining_days"`
	Expired       bool   `json:"expired"`
}

type tokenListResponse struct {
	UserID   string     `json:"user_id"`
	Username string     `json:"username"`
	Tokens   []tokenRow `json:"tokens"`
}

type tokenCreateResponse struct {
	Token         string `json:"token"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	UserID        string `json:"user_id"`
	Username      string `json:"username"`
	Status        string `json:"status"`
	IssuedBy      string `json:"issued_by"`
	IssuedByAdmin bool   `json:"issued_by_admin"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
	RemainingDays int    `json:"remaining_days"`
}

type tokenMutationResponse struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Revoked bool   `json:"revoked"`
	Deleted bool   `json:"deleted"`
}

// ---------- Output helpers ----------

func humanTime(ts int64) string {
	if ts <= 0 {
		return "-"
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func textCell(value string) string {
	if value == "" {
		return "-"
	}
	replacer := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ")
	return replacer.Replace(value)
}

func writeTable(w io.Writer, headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	writeLine := func(cells []string) error {
		clean := make([]string, len(cells))
		for i, cell := range cells {
			clean[i] = textCell(cell)
		}
		_, err := fmt.Fprintln(tw, strings.Join(clean, "\t"))
		return err
	}
	if err := writeLine(headers); err != nil {
		return err
	}
	for _, row := range rows {
		if err := writeLine(row); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func jsonBody(value any) (io.Reader, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}

// ---------- status ----------

func cmdStatus(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if _, err := wantPositionals(args, 0, "status"); err != nil {
		return err
	}
	resp, err := client.do(http.MethodGet, "/niwari/api/status", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var status statusResponse
	if err := decodeResponse(resp, &status); err != nil {
		return err
	}
	roles := status.User.Roles
	if len(roles) == 0 && status.User.Role != "" {
		roles = []string{status.User.Role}
	}
	permissions := "none"
	if len(status.Permissions) > 0 {
		permissions = strings.Join(status.Permissions, ", ")
	}
	deploy := "disabled"
	if status.DeployEnabled {
		deploy = "enabled"
	}
	lines := []string{
		"Gateway:     " + textCell(status.URL),
		"User:        " + textCell(status.User.Username) + " (" + textCell(status.User.ID) + ")",
		"Roles:       " + textCell(strings.Join(roles, ", ")),
		"Auth:        " + textCell(status.Auth),
		"Deploy:      " + deploy,
		"Permissions: " + textCell(permissions),
	}
	return writeString(opts.Stdout, strings.Join(lines, "\n")+"\n")
}

// ---------- deploy ----------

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
	resp, err := client.do(http.MethodPost, "/niwari/home/deploy/requests", body, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var req deployRequest
	if err := decodeResponse(resp, &req); err != nil {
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
	resp, err := client.do(http.MethodGet, "/niwari/deploy/api/requests", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list deployListResponse
	if err := decodeResponse(resp, &list); err != nil {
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
	resp, err := client.do(http.MethodGet, "/niwari/deploy/api/requests/"+url.PathEscape(id), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var detail deployApproveResponse
	if err := decodeResponse(resp, &detail); err != nil {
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
	resp, err := client.do(http.MethodPost, path, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	if !approve {
		var req deployRequest
		if err := decodeResponse(resp, &req); err != nil {
			return err
		}
		return writeString(opts.Stdout, "Rejected deploy request "+textCell(req.ID)+".\n")
	}
	var result deployApproveResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	line := "Approved deploy request " + textCell(result.Request.ID) + "."
	if result.Job != nil {
		line += " Job " + textCell(result.Job.ID) + " (" + textCell(result.Job.Status) + ")."
	}
	return writeString(opts.Stdout, line+"\n")
}

// ---------- transfer ----------

func cmdTransfer(client *apiClient, opts Options, jsonMode bool, args []string) error {
	if len(args) == 0 {
		return &usageError{message: "transfer requires a subcommand: put, get, list, rm"}
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "put":
		return transferPutCommand(client, opts, jsonMode, rest)
	case "get":
		return transferGetCommand(client, opts, jsonMode, rest)
	case "list":
		if _, err := wantPositionals(rest, 0, "transfer list"); err != nil {
			return err
		}
		return transferListCommand(client, opts, jsonMode)
	case "rm":
		names, err := wantPositionals(rest, 1, "transfer rm")
		if err != nil {
			return err
		}
		return transferRmCommand(client, opts, jsonMode, names[0])
	default:
		return &usageError{message: fmt.Sprintf("unknown transfer subcommand %q", sub)}
	}
}

func transferPutCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, flags, err := parseCommandArgs(args, map[string]string{"--name": "name"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: "transfer put expects <file>"}
	}
	remoteName, hasName := flags["name"]
	if !hasName {
		remoteName = filepath.Base(positionals[0])
	}
	if remoteName == "" || remoteName == "." || remoteName == "/" {
		return &usageError{message: "remote file name must not be empty"}
	}
	file, err := os.Open(positionals[0])
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", positionals[0])
	}
	resp, err := client.do(http.MethodPut, "/niwari/transfer/"+url.PathEscape(remoteName), file, "application/octet-stream")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result transferMutation
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, fmt.Sprintf("Uploaded %s (%d bytes) to instance %s.\n",
		textCell(result.Name), result.Size, textCell(result.InstanceID)))
}

func transferGetCommand(client *apiClient, opts Options, jsonMode bool, args []string) error {
	positionals, flags, err := parseCommandArgs(args, map[string]string{"-o": "output", "--output": "output"})
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return &usageError{message: "transfer get expects <name> [-o <file>]"}
	}
	name := positionals[0]
	outputPath := flags["output"]
	if outputPath == "-" {
		outputPath = ""
	}
	resp, err := client.do(http.MethodGet, "/niwari/transfer/"+url.PathEscape(name), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return err
	}
	if outputPath != "" {
		size, err := saveTransferFile(resp.Body, outputPath)
		if err != nil {
			return err
		}
		if jsonMode {
			return writeJSONValue(opts.Stdout, map[string]any{
				"name": name, "size": size, "path": outputPath,
			})
		}
		return writeString(opts.Stdout, fmt.Sprintf("Saved %s to %s (%d bytes).\n",
			textCell(name), outputPath, size))
	}
	if jsonMode {
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		return writeJSONValue(opts.Stdout, map[string]any{
			"name":           name,
			"size":           len(data),
			"content_base64": base64.StdEncoding.EncodeToString(data),
		})
	}
	_, err = io.Copy(opts.Stdout, resp.Body)
	return err
}

func saveTransferFile(body io.Reader, path string) (int64, error) {
	file, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	size, copyErr := io.Copy(file, body)
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return 0, closeErr
	}
	return size, nil
}

func transferListCommand(client *apiClient, opts Options, jsonMode bool) error {
	resp, err := client.do(http.MethodGet, "/niwari/transfer", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list transferListResponse
	if err := decodeResponse(resp, &list); err != nil {
		return err
	}
	if len(list.Files) == 0 {
		return writeString(opts.Stdout, "No files.\n")
	}
	rows := make([][]string, 0, len(list.Files))
	for _, file := range list.Files {
		rows = append(rows, []string{file.Name, fmt.Sprintf("%d", file.Size), humanTime(file.ModifiedAt)})
	}
	if err := writeString(opts.Stdout, "Instance: "+textCell(list.InstanceID)+"\n"); err != nil {
		return err
	}
	return writeTable(opts.Stdout, []string{"NAME", "SIZE", "MODIFIED"}, rows)
}

func transferRmCommand(client *apiClient, opts Options, jsonMode bool, name string) error {
	resp, err := client.do(http.MethodDelete, "/niwari/transfer/"+url.PathEscape(name), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result transferMutation
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, fmt.Sprintf("Deleted %s (%d bytes).\n", textCell(result.Name), result.Size))
}

// ---------- secret ----------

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
	resp, err := client.do(http.MethodGet, "/niwari/api/secrets", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list secretListResponse
	if err := decodeResponse(resp, &list); err != nil {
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
	resp, err := client.do(http.MethodPut, "/niwari/api/secrets/"+url.PathEscape(positionals[0]), body, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result secretSetResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	message := "Saved secret " + textCell(result.Name) + "."
	if result.Overwritten {
		message += " (overwritten)"
	}
	return writeString(opts.Stdout, message+"\n")
}

func secretRmCommand(client *apiClient, opts Options, jsonMode bool, name string) error {
	resp, err := client.do(http.MethodDelete, "/niwari/api/secrets/"+url.PathEscape(name), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result struct {
		Name    string `json:"name"`
		Deleted bool   `json:"deleted"`
	}
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted secret "+textCell(result.Name)+".\n")
}

// ---------- initial environment ----------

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
	resp, err := client.do(http.MethodGet, "/niwari/api/env", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list envListResponse
	if err := decodeResponse(resp, &list); err != nil {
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
	resp, err := client.do(http.MethodPut, "/niwari/api/env/"+url.PathEscape(key), body, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result envSetResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, "Set "+textCell(result.Key)+"="+textCell(result.Value)+".\n")
}

func envRmCommand(client *apiClient, opts Options, jsonMode bool, key string) error {
	resp, err := client.do(http.MethodDelete, "/niwari/api/env/"+url.PathEscape(key), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result struct {
		Key     string `json:"key"`
		Deleted bool   `json:"deleted"`
	}
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted environment variable "+textCell(result.Key)+".\n")
}

// ---------- secret-proxy approvals ----------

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
	resp, err := client.do(http.MethodGet, "/niwari/api/approvals", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list approvalListResponse
	if err := decodeResponse(resp, &list); err != nil {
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
	resp, err := client.do(http.MethodPost, "/niwari/api/approvals/"+url.PathEscape(id)+"/"+action, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result approvalDecisionResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	verb := "Rejected"
	if result.Approved {
		verb = "Approved"
	}
	return writeString(opts.Stdout, verb+" approval "+textCell(result.ID)+".\n")
}

// ---------- API tokens ----------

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
		positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
		if err != nil {
			return err
		}
		if len(positionals) != 0 {
			return &usageError{message: fmt.Sprintf("token list expects 0 argument(s), got %d", len(positionals))}
		}
		return tokenListCommand(client, opts, jsonMode, flags["user"])
	case "create":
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
	case "revoke":
		positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
		if err != nil {
			return err
		}
		if len(positionals) != 1 {
			return &usageError{message: fmt.Sprintf("token revoke expects 1 argument(s), got %d", len(positionals))}
		}
		return tokenRevokeCommand(client, opts, jsonMode, positionals[0], flags["user"])
	case "rm", "delete":
		positionals, flags, err := parseCommandArgs(rest, map[string]string{"--user": "user"})
		if err != nil {
			return err
		}
		if len(positionals) != 1 {
			return &usageError{message: fmt.Sprintf("token rm expects 1 argument(s), got %d", len(positionals))}
		}
		return tokenDeleteCommand(client, opts, jsonMode, positionals[0], flags["user"])
	default:
		return &usageError{message: fmt.Sprintf("unknown token subcommand %q", sub)}
	}
}

func tokenListCommand(client *apiClient, opts Options, jsonMode bool, user string) error {
	resp, err := client.do(http.MethodGet, "/niwari/api/tokens"+tokenUserQuery(user), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var list tokenListResponse
	if err := decodeResponse(resp, &list); err != nil {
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
	resp, err := client.do(http.MethodPost, "/niwari/api/tokens"+tokenUserQuery(user), body, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result tokenCreateResponse
	if err := decodeResponse(resp, &result); err != nil {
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
	resp, err := client.do(http.MethodPost, "/niwari/api/tokens/"+url.PathEscape(id)+"/revoke"+tokenUserQuery(user), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result tokenMutationResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, "Revoked API token "+textCell(result.ID)+" ("+textCell(result.Name)+").\n")
}

func tokenDeleteCommand(client *apiClient, opts Options, jsonMode bool, id, user string) error {
	resp, err := client.do(http.MethodDelete, "/niwari/api/tokens/"+url.PathEscape(id)+tokenUserQuery(user), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if jsonMode {
		return emitRawJSON(opts.Stdout, resp)
	}
	if err := checkResponse(resp); err != nil {
		return err
	}
	var result tokenMutationResponse
	if err := decodeResponse(resp, &result); err != nil {
		return err
	}
	return writeString(opts.Stdout, "Deleted API token "+textCell(result.ID)+" ("+textCell(result.Name)+").\n")
}
