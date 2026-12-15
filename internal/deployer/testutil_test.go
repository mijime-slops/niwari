package deployer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type testAPIError struct {
	StatusCode int
	Message    string
	JobID      string
}

func asAPIError(err error) (*testAPIError, bool) {
	var apiErr *testAPIError
	if errors.As(err, &apiErr) {
		return apiErr, true
	}
	return nil, false
}

func (e *testAPIError) Error() string {
	if e.JobID != "" {
		return fmt.Sprintf("unitdeploy returned %d: %s (active job %s)", e.StatusCode, e.Message, e.JobID)
	}
	return fmt.Sprintf("unitdeploy returned %d: %s", e.StatusCode, e.Message)
}

type testClient struct {
	http   *http.Client
	caller string
	token  string
}

func newTestClient(socketPath, caller, token string, timeout time.Duration) *testClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &testClient{http: &http.Client{Transport: transport, Timeout: timeout}, caller: caller, token: token}
}

func (c *testClient) do(ctx context.Context, method, path string, body any, out any) ([]byte, error) {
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
	req.Header.Set(HeaderCaller, c.caller)
	req.Header.Set(HeaderToken, c.token)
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
		apiErr := &testAPIError{StatusCode: resp.StatusCode}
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
		return nil, apiErr
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

func (c *testClient) ListServices(ctx context.Context) ([]ServiceInfo, error) {
	var out struct {
		Services []ServiceInfo `json:"services"`
	}
	_, err := c.do(ctx, http.MethodGet, "/v1/services", nil, &out)
	return out.Services, err
}

func (c *testClient) Deploy(ctx context.Context, service, branch, actor string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodPost, "/v1/deploy", map[string]string{"service": service, "branch": branch, "actor": actor}, &job)
	return job, err
}

func (c *testClient) Rollback(ctx context.Context, service, actor string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodPost, "/v1/rollback", map[string]string{"service": service, "actor": actor}, &job)
	return job, err
}

func (c *testClient) UnitOp(ctx context.Context, service, unit, action, actor string) (Job, error) {
	var job Job
	body := map[string]string{"service": service, "action": action, "actor": actor}
	if unit != "" {
		body["unit"] = unit
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/unit", body, &job)
	return job, err
}

func (c *testClient) GetJob(ctx context.Context, id string) (Job, error) {
	var job Job
	_, err := c.do(ctx, http.MethodGet, "/v1/jobs/"+id, nil, &job)
	return job, err
}

func (c *testClient) Logs(ctx context.Context, id string) (string, error) {
	raw, err := c.do(ctx, http.MethodGet, "/v1/jobs/"+id+"/logs", nil, nil)
	return string(raw), err
}

func (c *testClient) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	var out struct {
		Entries []AuditEntry `json:"entries"`
	}
	_, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/audit?limit=%d", limit), nil, &out)
	return out.Entries, err
}

func (c *testClient) ListSecrets(ctx context.Context) ([]SecretMetadata, error) {
	var out struct {
		Secrets []SecretMetadata `json:"secrets"`
	}
	_, err := c.do(ctx, http.MethodGet, "/v1/secrets", nil, &out)
	return out.Secrets, err
}

func (c *testClient) PutSecret(ctx context.Context, name, value string, permissions map[string][]string) (bool, error) {
	var out struct {
		Created bool `json:"created"`
	}
	body := map[string]any{"name": name, "value": value}
	if permissions != nil {
		body["permissions"] = permissions
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/secrets", body, &out)
	return out.Created, err
}

func (c *testClient) GetSecret(ctx context.Context, name string) (string, error) {
	var out struct {
		Value string `json:"value"`
	}
	_, err := c.do(ctx, http.MethodGet, "/v1/secrets/"+name, nil, &out)
	return out.Value, err
}

func (c *testClient) DeleteSecret(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/secrets/"+name, nil, nil)
	return err
}
