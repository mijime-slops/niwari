package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

type fakeDeployCall struct {
	Method  string
	Service string
	Branch  string
	Actor   string
}

type fakeDeployer struct {
	t      *testing.T
	socket string
	token  string

	mu           sync.Mutex
	calls        []fakeDeployCall
	jobs         map[string]deploy.Job
	logs         map[string]string
	nextJob      int
	deployStatus int
	deployErr    string
}

func newFakeDeployer(t *testing.T) *fakeDeployer {
	t.Helper()
	dir := t.TempDir()
	f := &fakeDeployer{
		t: t, socket: filepath.Join(dir, "deployer.sock"),
		token: "fake-deployer-token-1234567890",
		jobs:  make(map[string]deploy.Job), logs: make(map[string]string),
	}
	ln, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	authCheck := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Niwamon-Caller") != "niwari" || r.Header.Get("X-Niwamon-Token") != f.token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid caller credentials"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []deploy.ServiceInfo{{
			Name: "niwari", TargetBranch: "main", Unit: "niwari.service", Rollback: "git",
		}}})
	})
	mux.HandleFunc("POST /v1/deploy", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		var body struct {
			Service string `json:"service"`
			Branch  string `json:"branch"`
			Actor   string `json:"actor"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, fakeDeployCall{Method: "deploy", Service: body.Service, Branch: body.Branch, Actor: body.Actor})
		status, errMsg := f.deployStatus, f.deployErr
		if status != 0 {
			f.mu.Unlock()
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": errMsg, "job_id": "job_active"})
			return
		}
		f.nextJob++
		job := deploy.Job{
			ID: fmt.Sprintf("job_test_%d", f.nextJob), Operation: "deploy", Service: body.Service,
			Branch: body.Branch, Actor: body.Actor, Caller: "niwari", Status: "queued",
			CreatedAt: time.Now().Unix(),
		}
		f.jobs[job.ID] = job
		f.logs[job.ID] = "[t] build-ok\n"
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(job)
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		var body struct {
			Service string `json:"service"`
			Actor   string `json:"actor"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, fakeDeployCall{Method: "rollback", Service: body.Service, Actor: body.Actor})
		f.nextJob++
		job := deploy.Job{
			ID: fmt.Sprintf("job_rb_%d", f.nextJob), Operation: "rollback", Service: body.Service,
			Actor: body.Actor, Caller: "niwari", Status: "queued", CreatedAt: time.Now().Unix(),
		}
		f.jobs[job.ID] = job
		f.logs[job.ID] = "[t] rollback-ok\n"
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(job)
	})
	mux.HandleFunc("GET /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		f.mu.Lock()
		jobs := make([]deploy.Job, 0, len(f.jobs))
		for _, job := range f.jobs {
			jobs = append(jobs, job)
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"jobs": jobs})
	})
	mux.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		f.mu.Lock()
		job, ok := f.jobs[r.PathValue("id")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "job not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(job)
	})
	mux.HandleFunc("GET /v1/jobs/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		f.mu.Lock()
		logs, ok := f.logs[r.PathValue("id")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "job not found"})
			return
		}
		_, _ = w.Write([]byte(logs))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return f
}

func (f *fakeDeployer) snapshotCalls() []fakeDeployCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeDeployCall(nil), f.calls...)
}

func newDeployTestEnv(t *testing.T, fake *fakeDeployer) *testEnv {
	t.Helper()
	tokenPath := filepath.Join(t.TempDir(), "niwari.token")
	if err := os.WriteFile(tokenPath, []byte(fake.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }, func(cfg *config.Config) {
		cfg.DeploySocket = fake.socket
		cfg.DeployTokenFile = tokenPath
		cfg.DeployCaller = "niwari"
		cfg.DeployTimeout = 3 * time.Second
	})
}

func addTestUser(t *testing.T, e *testEnv, username, role, password string) string {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ids.New("usr")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.CreateUser(context.Background(), store.User{
		ID: id, Username: username, PasswordHash: hash, Role: role, Status: auth.StatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func doJSONRequest(t *testing.T, client *http.Client, method, target, csrf, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

func requireDeployAudit(t *testing.T, e *testEnv, action, target, missing string) {
	t.Helper()
	entries, _ := e.db.ListAudit(context.Background(), 100)
	for _, entry := range entries {
		if entry.Action == action && entry.Target == target {
			return
		}
	}
	t.Fatal(missing)
}

func checkDeployAuditActions(t *testing.T, e *testEnv, wants ...string) {
	t.Helper()
	auditLogs, _ := e.db.ListAudit(context.Background(), 100)
	seenAudit := map[string]bool{}
	for _, entry := range auditLogs {
		seenAudit[entry.Action] = true
	}
	for _, want := range wants {
		if !seenAudit[want] {
			t.Errorf("audit missing %s", want)
		}
	}
}

func checkMemberDeployPageAndRequestCreation(t *testing.T, e *testEnv, fake *fakeDeployer, memberClient *http.Client, memberID string) (string, string) {
	t.Helper()
	resp, body := doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member deploy page status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `action="/niwari/home/deploy/requests"`) {
		t.Fatalf("member page missing request form: %s", body)
	}
	if strings.Contains(body, `action="/niwari/admin/deploy/rollback"`) || strings.Contains(body, `action="/niwari/admin/deploy"`) {
		t.Fatalf("member page exposes admin deploy controls: %s", body)
	}
	memberCSRF := csrfFrom(t, body)

	// Members cannot deploy directly.
	resp, _ = doRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy", url.Values{
		"csrf": {memberCSRF}, "service": {"niwari"}, "branch": {"feature/x"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member direct deploy status = %d", resp.StatusCode)
	}
	if len(fake.snapshotCalls()) != 0 {
		t.Fatal("member direct deploy reached the deployer")
	}

	// CSRF is required to create a request.
	resp, _ = doRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", url.Values{
		"service": {"niwari"}, "branch": {"feature/x"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("request without csrf status = %d", resp.StatusCode)
	}

	resp, _ = doRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", url.Values{
		"csrf": {memberCSRF}, "service": {"niwari"}, "branch": {"feature/x"}, "reason": {"fix bug"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/home/deploy?flash=request_created" {
		t.Fatalf("create request status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	requests, err := e.db.ListDeployRequests(context.Background(), memberID, 10)
	if err != nil || len(requests) != 1 {
		t.Fatalf("requests = %+v err=%v", requests, err)
	}
	reqID := requests[0].ID
	if requests[0].Status != "pending" || requests[0].RequesterID != memberID {
		t.Fatalf("request = %+v", requests[0])
	}
	requireDeployAudit(t, e, "deploy_request_create", reqID, "deploy_request_create audit missing")
	return memberCSRF, reqID
}

func checkMemberDeployAPI(t *testing.T, e *testEnv, memberClient *http.Client, reqID string) {
	t.Helper()
	// Member API: list and detail work for own requests.
	resp, body := doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/requests", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member api requests status = %d", resp.StatusCode)
	}
	var listResp struct {
		Requests []store.DeployRequest `json:"requests"`
	}
	if err := json.Unmarshal([]byte(body), &listResp); err != nil || len(listResp.Requests) != 1 || listResp.Requests[0].ID != reqID {
		t.Fatalf("member api requests = %s err=%v", body, err)
	}
	resp, body = doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/requests/"+reqID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, reqID) {
		t.Fatalf("member api request detail status=%d body=%s", resp.StatusCode, body)
	}
	resp, _ = doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/jobs/job_test_1", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member job api status = %d", resp.StatusCode)
	}
}

func checkAdminDeployPageAndApprovalCSRF(t *testing.T, e *testEnv, fake *fakeDeployer, adminClient *http.Client, reqID string) string {
	t.Helper()
	// Admin sees the pending request and approves it with CSRF.
	resp, adminBody := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/admin/deploy", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(adminBody, reqID) || !strings.Contains(adminBody, "feature/x") {
		t.Fatalf("admin deploy page status=%d body=%s", resp.StatusCode, adminBody)
	}
	adminCSRF := csrfFrom(t, adminBody)
	resp, _ = doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+reqID+"/approve", url.Values{})
	if resp.StatusCode != http.StatusForbidden || len(fake.snapshotCalls()) != 0 {
		t.Fatalf("approve without csrf status=%d calls=%v", resp.StatusCode, fake.snapshotCalls())
	}
	return adminCSRF
}

func approveDeployAndVerify(t *testing.T, e *testEnv, fake *fakeDeployer, adminClient *http.Client, reqID, adminCSRF string) string {
	t.Helper()
	resp, _ := doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+reqID+"/approve", url.Values{
		"csrf": {adminCSRF},
	})
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/niwari/admin/deploy/jobs/") {
		t.Fatalf("approve status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	calls := fake.snapshotCalls()
	if len(calls) != 1 || calls[0].Method != "deploy" || calls[0].Service != "niwari" || calls[0].Branch != "feature/x" || calls[0].Actor != "admin" {
		t.Fatalf("deployer calls = %+v", calls)
	}
	updated, err := e.db.GetDeployRequest(context.Background(), reqID)
	if err != nil || updated.Status != "approved" || updated.JobID == "" || updated.DecidedByName != "admin" {
		t.Fatalf("approved request = %+v err=%v", updated, err)
	}
	return updated.JobID
}

func checkSecondApproveConflicts(t *testing.T, e *testEnv, fake *fakeDeployer, adminClient *http.Client, reqID, adminCSRF string) {
	t.Helper()
	// Approving the same request again conflicts and does not call the deployer.
	resp, _ := doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+reqID+"/approve", url.Values{
		"csrf": {adminCSRF},
	})
	if resp.StatusCode != http.StatusConflict || len(fake.snapshotCalls()) != 1 {
		t.Fatalf("second approve status=%d calls=%v", resp.StatusCode, fake.snapshotCalls())
	}
}

func checkDeployJobPagesAndAPIs(t *testing.T, e *testEnv, adminClient, memberClient *http.Client, jobID, reqID string) {
	t.Helper()
	// Admin job page, API status and logs.
	resp, jobBody := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/admin/deploy/jobs/"+jobID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(jobBody, jobID) || !strings.Contains(jobBody, "build-ok") {
		t.Fatalf("job page status=%d body=%s", resp.StatusCode, jobBody)
	}
	resp, body := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/jobs/"+jobID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"status":"queued"`) {
		t.Fatalf("job api status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/jobs/"+jobID+"/logs", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "build-ok") {
		t.Fatalf("job logs api status=%d body=%s", resp.StatusCode, body)
	}

	// Member detail now includes job status from the deployer.
	resp, body = doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/requests/"+reqID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"status": "queued"`) && !strings.Contains(body, `"status":"queued"`) {
		t.Fatalf("member request detail status=%d body=%s", resp.StatusCode, body)
	}
}

func checkDeployOtherRequestHidden(t *testing.T, e *testEnv, memberClient *http.Client) {
	t.Helper()
	// Another user's request is hidden from the member (404, not 403).
	otherReq, err := e.db.CreateDeployRequest(context.Background(), store.DeployRequest{
		ID: "drq_other", RequesterID: e.admin, Service: "niwari", Branch: "feature/other",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/deploy/api/requests/"+otherReq.ID, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other request status = %d", resp.StatusCode)
	}
}

func checkAdminDirectDeployAndRollback(t *testing.T, e *testEnv, fake *fakeDeployer, adminClient *http.Client, adminCSRF string) {
	t.Helper()
	// Admin direct JSON deploy requires CSRF and reaches the deployer.
	resp, body := doJSONRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy", adminCSRF, `{"service":"niwari","branch":"feature/y"}`)
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(body, `"operation":"deploy"`) {
		t.Fatalf("direct deploy status=%d body=%s", resp.StatusCode, body)
	}
	resp, _ = doJSONRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy", "", `{"service":"niwari","branch":"feature/z"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("direct deploy without csrf status = %d", resp.StatusCode)
	}
	calls := fake.snapshotCalls()
	if len(calls) != 2 || calls[1].Branch != "feature/y" || calls[1].Actor != "admin" {
		t.Fatalf("calls after direct deploy = %+v", calls)
	}

	// Admin rollback through the API.
	resp, body = doJSONRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/rollback", adminCSRF, `{"service":"niwari"}`)
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(body, `"operation":"rollback"`) {
		t.Fatalf("rollback status=%d body=%s", resp.StatusCode, body)
	}
	calls = fake.snapshotCalls()
	if len(calls) != 3 || calls[2].Method != "rollback" || calls[2].Service != "niwari" {
		t.Fatalf("calls after rollback = %+v", calls)
	}
	checkDeployAuditActions(t, e, "deploy_request_create", "deploy_request_approve", "deploy_start", "deploy_rollback")
}

func checkMemberJSONRequestRejectAndConflict(t *testing.T, e *testEnv, adminClient, memberClient *http.Client, memberCSRF, adminCSRF string) {
	t.Helper()
	// Member creates a request via JSON API; admin rejects it.
	resp, body := doJSONRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", memberCSRF, `{"service":"niwari","branch":"feature/reject","reason":"not now"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("json request create status=%d body=%s", resp.StatusCode, body)
	}
	var created store.DeployRequest
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.Status != "pending" {
		t.Fatalf("created json = %s err=%v", body, err)
	}
	resp, _ = doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+created.ID+"/reject", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin/deploy?flash=request_rejected" {
		t.Fatalf("reject status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	rejected, _ := e.db.GetDeployRequest(context.Background(), created.ID)
	if rejected.Status != "rejected" {
		t.Fatalf("rejected status = %s", rejected.Status)
	}
	resp, _ = doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+created.ID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("approve rejected status = %d", resp.StatusCode)
	}
}

func TestDeployMemberRequestAndAdminApprovalFlow(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	memberPass := "member password test 123"
	memberID := addTestUser(t, e, "example", auth.RoleMember, memberPass)
	adminClient := login(t, e, "admin", e.password)
	memberClient := login(t, e, "example", memberPass)

	memberCSRF, reqID := checkMemberDeployPageAndRequestCreation(t, e, fake, memberClient, memberID)
	checkMemberDeployAPI(t, e, memberClient, reqID)
	adminCSRF := checkAdminDeployPageAndApprovalCSRF(t, e, fake, adminClient, reqID)
	jobID := approveDeployAndVerify(t, e, fake, adminClient, reqID, adminCSRF)
	checkSecondApproveConflicts(t, e, fake, adminClient, reqID, adminCSRF)
	checkDeployJobPagesAndAPIs(t, e, adminClient, memberClient, jobID, reqID)
	checkDeployOtherRequestHidden(t, e, memberClient)
	checkAdminDirectDeployAndRollback(t, e, fake, adminClient, adminCSRF)
	checkMemberJSONRequestRejectAndConflict(t, e, adminClient, memberClient, memberCSRF, adminCSRF)
}

func TestDeployApprovalFailureReleasesRequest(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	memberPass := "member password test 123"
	memberID := addTestUser(t, e, "example", auth.RoleMember, memberPass)
	adminClient := login(t, e, "admin", e.password)
	memberClient := login(t, e, "example", memberPass)
	_, body := doRequest(t, memberClient, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	memberCSRF := csrfFrom(t, body)
	resp, body := doJSONRequest(t, memberClient, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", memberCSRF, `{"service":"niwari","branch":"feature/fail"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", resp.StatusCode, body)
	}
	var created store.DeployRequest
	_ = json.Unmarshal([]byte(body), &created)
	_, adminBody := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/admin/deploy", nil)
	adminCSRF := csrfFrom(t, adminBody)

	fake.mu.Lock()
	fake.deployStatus = http.StatusConflict
	fake.deployErr = "service is busy"
	fake.mu.Unlock()
	resp, _ = doJSONRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+created.ID+"/approve", adminCSRF, `{}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed approve status = %d", resp.StatusCode)
	}
	req, _ := e.db.GetDeployRequest(context.Background(), created.ID)
	if req.Status != "pending" || req.JobID != "" {
		t.Fatalf("request after failed approve = %+v", req)
	}
	owned, _ := e.db.ListDeployRequests(context.Background(), memberID, 10)
	if len(owned) != 1 || owned[0].Status != "pending" {
		t.Fatalf("member requests = %+v", owned)
	}
	auditLogs, _ := e.db.ListAudit(context.Background(), 100)
	found := false
	for _, entry := range auditLogs {
		if entry.Action == "deploy_request_approve_failed" && entry.Target == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("approve failure audit missing")
	}
}

func TestDeployDisabledReturnsNotFound(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	adminClient := login(t, e, "admin", e.password)
	resp, _ := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/admin/deploy", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled deploy page status = %d", resp.StatusCode)
	}
	resp, _ = doRequest(t, adminClient, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", url.Values{
		"service": {"niwari"}, "branch": {"feature/x"},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled deploy request status = %d", resp.StatusCode)
	}
	resp, body := doRequest(t, adminClient, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, `href="/niwari/home/deploy"`) {
		t.Fatalf("home unexpectedly links deploy: status=%d body=%s", resp.StatusCode, body)
	}
}
