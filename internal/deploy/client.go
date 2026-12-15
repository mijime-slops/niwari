package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	headerCaller = "X-Unitdeploy-Caller"
	headerToken  = "X-Unitdeploy-Token"
)

// ServiceInfo is the non-secret metadata of one host-side deploy manifest.
type ServiceInfo struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	TargetBranch string `json:"target_branch"`
	Unit         string `json:"unit"`
	Rollback     string `json:"rollback"`
}

// Job is one asynchronous deploy or rollback job owned by the host agent.
type Job struct {
	ID             string `json:"id"`
	Operation      string `json:"operation"`
	Service        string `json:"service"`
	Branch         string `json:"branch,omitempty"`
	Actor          string `json:"actor"`
	Caller         string `json:"caller"`
	Status         string `json:"status"`
	Step           string `json:"step,omitempty"`
	CommitBefore   string `json:"commit_before,omitempty"`
	CommitAfter    string `json:"commit_after,omitempty"`
	RollbackCommit string `json:"rollback_commit,omitempty"`
	RolledBack     bool   `json:"rolled_back,omitempty"`
	Error          string `json:"error,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	StartedAt      int64  `json:"started_at,omitempty"`
	FinishedAt     int64  `json:"finished_at,omitempty"`
}

// APIError is a non-2xx response from the unitdeploy agent.
type APIError struct {
	StatusCode int
	Message    string
	JobID      string
}

func (e *APIError) Error() string {
	if e.JobID != "" {
		return fmt.Sprintf("unitdeploy returned %d: %s (active job %s)", e.StatusCode, e.Message, e.JobID)
	}
	return fmt.Sprintf("unitdeploy returned %d: %s", e.StatusCode, e.Message)
}

type Client struct {
	http   *http.Client
	caller string
	token  string
}

// ReadTokenFile reads the gateway's deployer token, requiring owner-only
// permissions so the shared host user boundary is visible.
func ReadTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("deploy token file %s must be mode 0600", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("deploy token file %s is empty", path)
	}
	return token, nil
}

func New(socketPath, caller, token string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		http:   &http.Client{Transport: transport, Timeout: timeout},
		caller: caller,
		token:  token,
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set(headerCaller, c.caller)
	req.Header.Set(headerToken, c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		var payload struct {
			Error string `json:"error"`
			JobID string `json:"job_id"`
		}
		if json.Unmarshal(raw, &payload) == nil && payload.Error != "" {
			apiErr.Message = payload.Error
		} else {
			apiErr.Message = strings.TrimSpace(string(raw))
		}
		apiErr.JobID = payload.JobID
		if apiErr.Message == "" {
			apiErr.Message = http.StatusText(resp.StatusCode)
		}
		return nil, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, fmt.Errorf("decode deployer response: %w", err)
		}
	}
	return raw, nil
}

func (c *Client) ListServices(ctx context.Context) ([]ServiceInfo, error) {
	var out struct {
		Services []ServiceInfo `json:"services"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/services", nil, &out); err != nil {
		return nil, err
	}
	return out.Services, nil
}

func (c *Client) Deploy(ctx context.Context, service, branch, actor string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodPost, "/v1/deploy", map[string]string{
		"service": service, "branch": branch, "actor": actor,
	}, &job)
	return job, err
}

func (c *Client) Rollback(ctx context.Context, service, actor string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodPost, "/v1/rollback", map[string]string{
		"service": service, "actor": actor,
	}, &job)
	return job, err
}

func (c *Client) GetJob(ctx context.Context, id string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(id), nil, &job)
	return job, err
}

func (c *Client) ListJobs(ctx context.Context, service string, limit int) ([]Job, error) {
	query := url.Values{}
	if service != "" {
		query.Set("service", service)
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/jobs"
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	if _, err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Jobs, nil
}

func (c *Client) Logs(ctx context.Context, id string) (string, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(id)+"/logs", nil, nil)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
