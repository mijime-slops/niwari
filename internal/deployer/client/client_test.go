package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/deployer"
)

func TestClientMethods(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "deployer.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerClientMethodHandlers(t, mux)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	c := New(socket, "operator", "test-token", 2*time.Second)
	ctx := context.Background()
	assertClientDeployOperations(t, ctx, c)
	assertClientJobOperations(t, ctx, c)
	assertClientAuditAndSecrets(t, ctx, c)
	assertClientBusyError(t, ctx, c)
}

func authenticateClientTestRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get(deployer.HeaderCaller) != "operator" || r.Header.Get(deployer.HeaderToken) != "test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid caller credentials"})
		return false
	}
	return true
}

func registerClientMethodHandlers(t *testing.T, mux *http.ServeMux) {
	registerClientDeployHandlers(t, mux)
	registerClientJobHandlers(t, mux)
	registerClientSecretHandlers(t, mux)
}

func registerClientDeployHandlers(t *testing.T, mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []deployer.ServiceInfo{{Name: "app", TargetBranch: "main", Unit: "app.service", Rollback: "git"}}})
	})
	mux.HandleFunc("POST /v1/deploy", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["service"] != "app" || req["branch"] != "feature/x" || req["actor"] != "admin" {
			t.Errorf("deploy body = %v", req)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(deployer.Job{ID: "job_test_1", Operation: "deploy", Service: "app", Branch: "feature/x", Status: "queued"})
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(deployer.Job{ID: "job_test_2", Operation: "rollback", Service: "app", Status: "queued"})
	})
	mux.HandleFunc("POST /v1/unit", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["service"] != "app" || req["action"] != "status" || req["unit"] != "app.service" || req["actor"] != "admin" {
			t.Errorf("unit body = %v", req)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(deployer.Job{ID: "job_test_3", Operation: "unit", Service: "app", Unit: "app.service", Action: "status", Status: "queued"})
	})
}

func registerClientJobHandlers(t *testing.T, mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/jobs/job_test_1", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(deployer.Job{ID: "job_test_1", Status: "succeeded", Step: "done"})
	})
	mux.HandleFunc("GET /v1/jobs/job_test_1/logs", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_, _ = w.Write([]byte("[t] build-ok\n"))
	})
	mux.HandleFunc("GET /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []deployer.Job{{ID: "job_test_1", Status: "succeeded"}}})
	})
	mux.HandleFunc("GET /v1/jobs/job_busy", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "busy", "job_id": "job_active"})
	})
}

func registerClientSecretHandlers(t *testing.T, mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": []deployer.AuditEntry{{Action: "deploy", Result: "succeeded"}}})
	})
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secrets": []deployer.SecretMetadata{{Name: "svc/KEY"}}})
	})
	mux.HandleFunc("POST /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		var req struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Name != "svc/KEY" || req.Value != "secret-value" {
			t.Errorf("secret body = %+v", req)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"name": req.Name, "created": true})
	})
	mux.HandleFunc("GET /v1/secrets/svc/KEY", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"name": "svc/KEY", "value": "secret-value"})
	})
	mux.HandleFunc("DELETE /v1/secrets/svc/KEY", func(w http.ResponseWriter, r *http.Request) {
		if !authenticateClientTestRequest(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": true})
	})
}

func assertClientDeployOperations(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	if services, err := c.ListServices(ctx); err != nil || len(services) != 1 || services[0].Name != "app" {
		t.Fatalf("services = %+v err=%v", services, err)
	}
	if job, err := c.Deploy(ctx, "app", "feature/x", "admin"); err != nil || job.ID != "job_test_1" {
		t.Fatalf("deploy = %+v err=%v", job, err)
	}
	if job, err := c.Rollback(ctx, "app", "admin"); err != nil || job.Operation != "rollback" {
		t.Fatalf("rollback = %+v err=%v", job, err)
	}
	if job, err := c.UnitOp(ctx, "app", "app.service", "status", "admin"); err != nil || job.ID != "job_test_3" {
		t.Fatalf("unit op = %+v err=%v", job, err)
	}
}

func assertClientJobOperations(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	if job, err := c.GetJob(ctx, "job_test_1"); err != nil || job.Status != "succeeded" {
		t.Fatalf("job = %+v err=%v", job, err)
	}
	if logs, err := c.Logs(ctx, "job_test_1"); err != nil || !strings.Contains(logs, "build-ok") {
		t.Fatalf("logs = %q err=%v", logs, err)
	}
	if jobs, err := c.ListJobs(ctx, "", 0); err != nil || len(jobs) != 1 {
		t.Fatalf("jobs = %+v err=%v", jobs, err)
	}
}

func assertClientAuditAndSecrets(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	if entries, err := c.ListAudit(ctx, 10); err != nil || len(entries) != 1 {
		t.Fatalf("audit = %+v err=%v", entries, err)
	}
	if created, err := c.PutSecret(ctx, "svc/KEY", "secret-value", nil); err != nil || !created {
		t.Fatalf("put secret created=%v err=%v", created, err)
	}
	if secrets, err := c.ListSecrets(ctx); err != nil || len(secrets) != 1 {
		t.Fatalf("secrets = %+v err=%v", secrets, err)
	}
	if value, err := c.GetSecret(ctx, "svc/KEY"); err != nil || value != "secret-value" {
		t.Fatalf("get secret = %q err=%v", value, err)
	}
	if err := c.DeleteSecret(ctx, "svc/KEY"); err != nil {
		t.Fatalf("delete secret: %v", err)
	}
}

func assertClientBusyError(t *testing.T, ctx context.Context, c *Client) {
	t.Helper()
	_, err := c.GetJob(ctx, "job_busy")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.JobID != "job_active" {
		t.Fatalf("error = %#v", err)
	}
}
