package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

var (
	deployServicePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	deployBranchPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

var deployFlashTranslations = map[string]string{
	"deploy_started":   "deploy.flash.deploy_started",
	"request_created":  "deploy.flash.request_created",
	"request_approved": "deploy.flash.request_approved",
	"request_rejected": "deploy.flash.request_rejected",
	"rollback_started": "deploy.flash.rollback_started",
}

// deployRoute keeps deploy endpoints a plain 404 when the integration is not
// configured, rather than letting the catch-all root proxy answer them.
func (s *Server) deployRoute(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.deployClient == nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// sessionCanManageDeploy reports whether the session may see every deploy
// request and job: approval, direct execution, rollback and log access all
// expose deployment-wide state.
func sessionCanManageDeploy(session *store.Session) bool {
	return sessionCanAny(session, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback, perms.LogsView)
}

func wantsDeployJSON(r *http.Request) bool {
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(contentType, "application/json") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

type deployInput struct {
	Service string `json:"service"`
	Branch  string `json:"branch"`
	Reason  string `json:"reason"`
}

func readDeployInput(r *http.Request) (deployInput, error) {
	var input deployInput
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		defer r.Body.Close()
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		if err := dec.Decode(&input); err != nil {
			return input, fmt.Errorf("invalid JSON body")
		}
		return input, nil
	}
	if err := r.ParseForm(); err != nil {
		return input, fmt.Errorf("invalid form body")
	}
	input.Service = r.FormValue("service")
	input.Branch = r.FormValue("branch")
	input.Reason = r.FormValue("reason")
	return input, nil
}

func validDeployBranch(branch string) bool {
	if branch == "" || len(branch) > 200 || !deployBranchPattern.MatchString(branch) {
		return false
	}
	if strings.HasPrefix(branch, "-") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") || strings.HasSuffix(branch, ".lock") {
		return false
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "//") || strings.Contains(branch, "@{") || strings.Contains(branch, "\\") {
		return false
	}
	return true
}

func deployHTTPStatus(err error) int {
	var apiErr *deploy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusBadRequest:
			return http.StatusBadRequest
		case http.StatusNotFound:
			return http.StatusNotFound
		case http.StatusConflict:
			return http.StatusConflict
		case http.StatusForbidden:
			return http.StatusForbidden
		}
	}
	return http.StatusBadGateway
}

func (s *Server) respondDeployError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if wantsDeployJSON(r) {
		writeJSONError(w, status, message)
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Error = message
	s.render(w, r, status, "error.html", data)
}

func deployWriteJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Server) deployFlash(r *http.Request) string {
	code := r.URL.Query().Get("flash")
	key, ok := deployFlashTranslations[code]
	if !ok {
		return ""
	}
	return s.tr(r, key)
}

func (s *Server) fillDeployPage(r *http.Request, data *viewData, admin bool) {
	ctx := r.Context()
	session := sessionFrom(r)
	data.DeployIsAdmin = admin
	services, err := s.deployClient.ListServices(ctx)
	if err != nil {
		data.DeployError = s.tr(r, "deploy.error.unavailable") + ": " + err.Error()
		s.log.Warn("list deployer services failed", "error", err)
	} else {
		data.DeployServices = services
	}
	if admin {
		jobs, err := s.deployClient.ListJobs(ctx, "", 20)
		if err != nil {
			s.log.Warn("list deployer jobs failed", "error", err)
		} else {
			data.DeployJobs = jobs
		}
	}
	// The home screen lists only the caller's own requests; the admin screen
	// lists every requester's rows.
	requesterID := session.UserID
	if admin {
		requesterID = ""
	}
	requests, err := s.store.ListDeployRequests(ctx, requesterID, 100)
	if err != nil {
		s.log.Warn("list deploy requests failed", "error", err)
	} else {
		data.DeployRequests = requests
	}
	data.DeployRequestJobs = make(map[string]string)
	for _, req := range requests {
		if req.JobID == "" {
			continue
		}
		if job, err := s.deployClient.GetJob(ctx, req.JobID); err == nil {
			data.DeployRequestJobs[req.ID] = job.Status
		}
	}
}

func (s *Server) handleHomeDeployPage(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	if flash := s.deployFlash(r); flash != "" {
		data.Flash = flash
	}
	s.fillDeployPage(r, &data, false)
	s.render(w, r, http.StatusOK, "deploy.html", data)
}

func (s *Server) handleAdminDeployPage(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	if flash := s.deployFlash(r); flash != "" {
		data.Flash = flash
	}
	s.fillDeployPage(r, &data, true)
	s.render(w, r, http.StatusOK, "deploy.html", data)
}

func (s *Server) handleDeployJobPage(w http.ResponseWriter, r *http.Request) {
	s.renderDeployJobPage(w, r, true)
}

// handleHomeDeployJobPage only serves jobs that belong to one of the
// caller's own deployment requests; global job details stay under /admin.
func (s *Server) handleHomeDeployJobPage(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	requests, err := s.store.ListDeployRequests(r.Context(), session.UserID, 1000)
	if err != nil {
		s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.request_failed"))
		return
	}
	id := r.PathValue("id")
	owned := false
	for _, req := range requests {
		if req.JobID == id {
			owned = true
			break
		}
	}
	if !owned {
		s.permissionDeniedPage(w, r)
		return
	}
	s.renderDeployJobPage(w, r, false)
}

func (s *Server) renderDeployJobPage(w http.ResponseWriter, r *http.Request, admin bool) {
	id := r.PathValue("id")
	job, err := s.deployClient.GetJob(r.Context(), id)
	if err != nil {
		s.respondDeployError(w, r, deployHTTPStatus(err), "get job failed: "+err.Error())
		return
	}
	logs, err := s.deployClient.Logs(r.Context(), id)
	if err != nil {
		s.log.Warn("get deployer job logs failed", "job", id, "error", err)
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	if flash := s.deployFlash(r); flash != "" {
		data.Flash = flash
	}
	s.fillDeployPage(r, &data, admin)
	data.DeployJob = &job
	data.DeployLogs = logs
	s.render(w, r, http.StatusOK, "deploy.html", data)
}

func (s *Server) handleDeployStart(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	input, err := readDeployInput(r)
	if err != nil {
		s.respondDeployError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	service := strings.TrimSpace(input.Service)
	branch := strings.TrimSpace(input.Branch)
	if !deployServicePattern.MatchString(service) || !validDeployBranch(branch) {
		s.respondDeployError(w, r, http.StatusBadRequest, s.tr(r, "deploy.error.invalid_input"))
		return
	}
	job, err := s.deployClient.Deploy(r.Context(), service, branch, actor.User.Username)
	if err != nil {
		_ = s.audit(r.Context(), actor.UserID, "deploy_start_failed", service, service+" / "+branch, err.Error())
		s.respondDeployError(w, r, deployHTTPStatus(err), s.tr(r, "deploy.error.start_failed")+": "+err.Error())
		return
	}
	_ = s.audit(r.Context(), actor.UserID, "deploy_start", job.ID, service+" / "+branch, job.ID)
	if wantsDeployJSON(r) {
		deployWriteJSON(w, http.StatusAccepted, job)
		return
	}
	http.Redirect(w, r, "/niwari/admin/deploy/jobs/"+url.PathEscape(job.ID)+"?flash=deploy_started", http.StatusSeeOther)
}

func (s *Server) handleDeployRequestCreate(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	input, err := readDeployInput(r)
	if err != nil {
		s.respondDeployError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	service := strings.TrimSpace(input.Service)
	branch := strings.TrimSpace(input.Branch)
	reason := strings.TrimSpace(input.Reason)
	if !deployServicePattern.MatchString(service) || !validDeployBranch(branch) {
		s.respondDeployError(w, r, http.StatusBadRequest, s.tr(r, "deploy.error.invalid_input"))
		return
	}
	if len(reason) > 500 || strings.ContainsAny(reason, "\r\n\x00") {
		s.respondDeployError(w, r, http.StatusBadRequest, s.tr(r, "deploy.error.invalid_reason"))
		return
	}
	id, err := ids.New("drq")
	if err != nil {
		s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.request_failed"))
		return
	}
	req, err := s.store.CreateDeployRequest(r.Context(), store.DeployRequest{
		ID: id, RequesterID: session.UserID, Service: service, Branch: branch, Reason: reason,
	})
	if err != nil {
		s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.request_failed"))
		return
	}
	_ = s.audit(r.Context(), session.UserID, "deploy_request_create", req.ID, service+" / "+branch, reason)
	if wantsDeployJSON(r) {
		deployWriteJSON(w, http.StatusCreated, req)
		return
	}
	http.Redirect(w, r, "/niwari/home/deploy?flash=request_created", http.StatusSeeOther)
}

func (s *Server) handleDeployRequestApprove(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	id := r.PathValue("id")
	claimed, err := s.store.ClaimDeployRequest(r.Context(), id, actor.UserID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.respondDeployError(w, r, http.StatusNotFound, s.tr(r, "deploy.error.request_not_found"))
		case errors.Is(err, store.ErrConflict):
			s.respondDeployError(w, r, http.StatusConflict, s.tr(r, "deploy.error.request_not_pending"))
		default:
			s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.approve_failed"))
		}
		return
	}
	job, err := s.deployClient.Deploy(r.Context(), claimed.Service, claimed.Branch, actor.User.Username)
	if err != nil {
		_ = s.store.ReleaseDeployRequest(r.Context(), id)
		_ = s.audit(r.Context(), actor.UserID, "deploy_request_approve_failed", id, claimed.Service+" / "+claimed.Branch, err.Error())
		s.respondDeployError(w, r, deployHTTPStatus(err), s.tr(r, "deploy.error.approve_failed")+": "+err.Error())
		return
	}
	if err := s.store.CompleteDeployRequest(r.Context(), id, job.ID); err != nil {
		s.log.Error("complete deploy request failed", "request", id, "job", job.ID, "error", err)
		s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.approve_failed")+": "+err.Error())
		return
	}
	updated, _ := s.store.GetDeployRequest(r.Context(), id)
	_ = s.audit(r.Context(), actor.UserID, "deploy_request_approve", id, claimed.Service+" / "+claimed.Branch, job.ID)
	if wantsDeployJSON(r) {
		deployWriteJSON(w, http.StatusOK, map[string]any{"request": updated, "job": job})
		return
	}
	http.Redirect(w, r, "/niwari/admin/deploy/jobs/"+url.PathEscape(job.ID)+"?flash=request_approved", http.StatusSeeOther)
}

func (s *Server) handleDeployRequestReject(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	id := r.PathValue("id")
	req, err := s.store.RejectDeployRequest(r.Context(), id, actor.UserID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.respondDeployError(w, r, http.StatusNotFound, s.tr(r, "deploy.error.request_not_found"))
		case errors.Is(err, store.ErrConflict):
			s.respondDeployError(w, r, http.StatusConflict, s.tr(r, "deploy.error.request_not_pending"))
		default:
			s.respondDeployError(w, r, http.StatusInternalServerError, s.tr(r, "deploy.error.reject_failed"))
		}
		return
	}
	_ = s.audit(r.Context(), actor.UserID, "deploy_request_reject", req.ID, req.Service+" / "+req.Branch, "")
	if wantsDeployJSON(r) {
		deployWriteJSON(w, http.StatusOK, req)
		return
	}
	http.Redirect(w, r, "/niwari/admin/deploy?flash=request_rejected", http.StatusSeeOther)
}

func (s *Server) handleDeployRollback(w http.ResponseWriter, r *http.Request) {
	actor := sessionFrom(r)
	input, err := readDeployInput(r)
	if err != nil {
		s.respondDeployError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	service := strings.TrimSpace(input.Service)
	if !deployServicePattern.MatchString(service) {
		s.respondDeployError(w, r, http.StatusBadRequest, s.tr(r, "deploy.error.invalid_input"))
		return
	}
	job, err := s.deployClient.Rollback(r.Context(), service, actor.User.Username)
	if err != nil {
		_ = s.audit(r.Context(), actor.UserID, "deploy_rollback_failed", service, service, err.Error())
		s.respondDeployError(w, r, deployHTTPStatus(err), s.tr(r, "deploy.error.rollback_failed")+": "+err.Error())
		return
	}
	_ = s.audit(r.Context(), actor.UserID, "deploy_rollback", job.ID, service, job.ID)
	if wantsDeployJSON(r) {
		deployWriteJSON(w, http.StatusAccepted, job)
		return
	}
	http.Redirect(w, r, "/niwari/admin/deploy/jobs/"+url.PathEscape(job.ID)+"?flash=rollback_started", http.StatusSeeOther)
}

func (s *Server) handleDeployAPIRequests(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	requesterID := session.UserID
	if sessionCanManageDeploy(session) {
		requesterID = ""
	}
	requests, err := s.store.ListDeployRequests(r.Context(), requesterID, 100)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "deploy.error.request_failed"))
		return
	}
	if requests == nil {
		requests = []store.DeployRequest{}
	}
	deployWriteJSON(w, http.StatusOK, map[string]any{"requests": requests})
}

func (s *Server) handleDeployAPIRequest(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	req, err := s.store.GetDeployRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, s.tr(r, "deploy.error.request_not_found"))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, s.tr(r, "deploy.error.request_failed"))
		return
	}
	if !sessionCanManageDeploy(session) && req.RequesterID != session.UserID {
		// Do not reveal that another user's request exists.
		writeJSONError(w, http.StatusNotFound, s.tr(r, "deploy.error.request_not_found"))
		return
	}
	response := struct {
		Request store.DeployRequest `json:"request"`
		Job     *deploy.Job         `json:"job,omitempty"`
	}{Request: req}
	if req.JobID != "" {
		if job, err := s.deployClient.GetJob(r.Context(), req.JobID); err == nil {
			response.Job = &job
		}
	}
	deployWriteJSON(w, http.StatusOK, response)
}

func (s *Server) handleDeployAPIJob(w http.ResponseWriter, r *http.Request) {
	job, err := s.deployClient.GetJob(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSONError(w, deployHTTPStatus(err), "get job failed: "+err.Error())
		return
	}
	deployWriteJSON(w, http.StatusOK, job)
}

func (s *Server) handleDeployAPIJobLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	logs, err := s.deployClient.Logs(r.Context(), id)
	if err != nil {
		writeJSONError(w, deployHTTPStatus(err), "get job logs failed: "+err.Error())
		return
	}
	deployWriteJSON(w, http.StatusOK, map[string]string{"job_id": id, "logs": logs})
}
