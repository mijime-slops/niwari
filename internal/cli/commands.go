package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

type deleteResponse struct {
	Name    string `json:"name"`
	Key     string `json:"key"`
	Deleted bool   `json:"deleted"`
}

func deleteResource(client *apiClient, opts Options, jsonMode bool, path string) (deleteResponse, error) {
	var result deleteResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodDelete, path, nil, "", &result); done || err != nil {
		return deleteResponse{}, err
	}
	return result, nil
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
	var status statusResponse
	if done, err := client.callJSON(opts, jsonMode, http.MethodGet, "/niwari/api/status", nil, "", &status); done || err != nil {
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
