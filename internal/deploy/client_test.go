package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("token-value-1234567890\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(path); err == nil {
		t.Fatal("group/world-readable token accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := ReadTokenFile(path)
	if err != nil || token != "token-value-1234567890" {
		t.Fatalf("token = %q err=%v", token, err)
	}
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(path); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := ReadTokenFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing token file accepted")
	}
}

func TestClientUnixProtocol(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "deployer.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	mux := http.NewServeMux()
	registerUnixProtocolHandlers(t, mux)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	c := New(socket, "niwari", "test-token", 2*time.Second)
	ctx := context.Background()
	assertUnixProtocolDeployCalls(t, ctx, c)
	assertUnixProtocolJobQueries(t, ctx, c)
	assertUnixProtocolBusyError(t, ctx, c)
}

func registerUnixProtocolHandlers(t *testing.T, mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []ServiceInfo{{Name: "niwari", TargetBranch: "main", Unit: "niwari.service", Rollback: "git"}}})
	})
	mux.HandleFunc("POST /v1/deploy", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["service"] != "niwari" || body["branch"] != "feature/x" || body["actor"] != "admin" {
			t.Errorf("body = %v", body)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(Job{ID: "job_test_1", Operation: "deploy", Service: "niwari", Branch: "feature/x", Status: "queued"})
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(Job{ID: "job_test_2", Operation: "rollback", Service: "niwari", Status: "queued"})
	})
	mux.HandleFunc("GET /v1/jobs/job_test_1", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		_ = json.NewEncoder(w).Encode(Job{ID: "job_test_1", Status: "succeeded", Step: "done", CommitAfter: "abc"})
	})
	mux.HandleFunc("GET /v1/jobs/job_test_1/logs", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		_, _ = w.Write([]byte("[t] build-ok\n"))
	})
	mux.HandleFunc("GET /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		if r.URL.Query().Get("service") != "niwari" {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []Job{{ID: "job_test_1", Status: "succeeded"}}})
	})
	mux.HandleFunc("GET /v1/jobs/job_busy", func(w http.ResponseWriter, r *http.Request) {
		checkAuth(t, r)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "service is busy", "job_id": "job_active"})
	})
}

func assertUnixProtocolDeployCalls(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	services, err := c.ListServices(ctx)
	if err != nil || len(services) != 1 || services[0].Name != "niwari" {
		t.Fatalf("services = %+v err=%v", services, err)
	}
	job, err := c.Deploy(ctx, "niwari", "feature/x", "admin")
	if err != nil || job.ID != "job_test_1" {
		t.Fatalf("deploy = %+v err=%v", job, err)
	}
	rb, err := c.Rollback(ctx, "niwari", "admin")
	if err != nil || rb.Operation != "rollback" {
		t.Fatalf("rollback = %+v err=%v", rb, err)
	}
}

func assertUnixProtocolJobQueries(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	got, err := c.GetJob(ctx, "job_test_1")
	if err != nil || got.Status != "succeeded" {
		t.Fatalf("job = %+v err=%v", got, err)
	}
	logs, err := c.Logs(ctx, "job_test_1")
	if err != nil || !strings.Contains(logs, "build-ok") {
		t.Fatalf("logs = %q err=%v", logs, err)
	}
	jobs, err := c.ListJobs(ctx, "niwari", 5)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("jobs = %+v err=%v", jobs, err)
	}
}

func assertUnixProtocolBusyError(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	_, err := c.GetJob(ctx, "job_busy")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.JobID != "job_active" || !strings.Contains(apiErr.Message, "busy") {
		t.Fatalf("error = %#v", err)
	}
}

func checkAuth(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Header.Get(headerCaller) != "niwari" || r.Header.Get(headerToken) != "test-token" {
		t.Errorf("missing auth headers: %v", r.Header)
	}
}
