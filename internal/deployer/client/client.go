package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/deployer"
)

// APIError is a non-2xx response from the deployer.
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
	req.Header.Set(deployer.HeaderCaller, c.caller)
	req.Header.Set(deployer.HeaderToken, c.token)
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
			return nil, fmt.Errorf("decode response: %w", err)
		}
	}
	return raw, nil
}

func (c *Client) ListServices(ctx context.Context) ([]deployer.ServiceInfo, error) {
	var out struct {
		Services []deployer.ServiceInfo `json:"services"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/services", nil, &out); err != nil {
		return nil, err
	}
	return out.Services, nil
}

func (c *Client) Deploy(ctx context.Context, service, branch, actor string) (deployer.Job, error) {
	var job deployer.Job
	_, err := c.do(ctx, http.MethodPost, "/v1/deploy", map[string]string{
		"service": service, "branch": branch, "actor": actor,
	}, &job)
	return job, err
}

func (c *Client) Rollback(ctx context.Context, service, actor string) (deployer.Job, error) {
	var job deployer.Job
	_, err := c.do(ctx, http.MethodPost, "/v1/rollback", map[string]string{
		"service": service, "actor": actor,
	}, &job)
	return job, err
}

func (c *Client) UnitOp(ctx context.Context, service, unit, action, actor string) (deployer.Job, error) {
	var job deployer.Job
	body := map[string]string{"service": service, "action": action, "actor": actor}
	if unit != "" {
		body["unit"] = unit
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/unit", body, &job)
	return job, err
}

func (c *Client) GetJob(ctx context.Context, id string) (deployer.Job, error) {
	var job deployer.Job
	_, err := c.do(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(id), nil, &job)
	return job, err
}

func (c *Client) ListJobs(ctx context.Context, service string, limit int) ([]deployer.Job, error) {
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
		Jobs []deployer.Job `json:"jobs"`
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

func (c *Client) ListAudit(ctx context.Context, limit int) ([]deployer.AuditEntry, error) {
	path := "/v1/audit"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out struct {
		Entries []deployer.AuditEntry `json:"entries"`
	}
	if _, err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Entries, nil
}

func (c *Client) ListSecrets(ctx context.Context) ([]deployer.SecretMetadata, error) {
	var out struct {
		Secrets []deployer.SecretMetadata `json:"secrets"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/secrets", nil, &out); err != nil {
		return nil, err
	}
	return out.Secrets, nil
}

func (c *Client) PutSecret(ctx context.Context, name, value string, permissions map[string][]string) (created bool, err error) {
	var out struct {
		Created bool `json:"created"`
	}
	body := map[string]any{"name": name, "value": value}
	if permissions != nil {
		body["permissions"] = permissions
	}
	_, err = c.do(ctx, http.MethodPost, "/v1/secrets", body, &out)
	return out.Created, err
}

func (c *Client) GetSecret(ctx context.Context, name string) (string, error) {
	var out struct {
		Value string `json:"value"`
	}
	_, err := c.do(ctx, http.MethodGet, "/v1/secrets/"+name, nil, &out)
	return out.Value, err
}

func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/secrets/"+name, nil, nil)
	return err
}
