package deployer

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	HeaderCaller = "X-Unitdeploy-Caller"
	HeaderToken  = "X-Unitdeploy-Token"
)

type connContextKey struct{}

type Server struct {
	cfg       Config
	manifests map[string]*Manifest
	secrets   *SecretStore
	audit     *AuditLog
	engine    *Engine
	logger    *slog.Logger

	mux        *http.ServeMux
	httpServer *http.Server
	listener   net.Listener
}

func NewServer(cfg Config, manifests map[string]*Manifest, secrets *SecretStore, audit *AuditLog, engine *Engine, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{
		cfg: cfg, manifests: manifests, secrets: secrets, audit: audit, engine: engine, logger: logger,
		mux: http.NewServeMux(),
	}
	s.routes()
	s.httpServer = &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey{}, c)
		},
	}
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /v1/healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/services", s.require(CapJobsRead, s.handleServices))
	s.mux.HandleFunc("POST /v1/deploy", s.require(CapDeploy, s.handleDeploy))
	s.mux.HandleFunc("POST /v1/rollback", s.require(CapRollback, s.handleRollback))
	s.mux.HandleFunc("POST /v1/unit", s.require(CapUnitControl, s.handleUnitOp))
	s.mux.HandleFunc("GET /v1/jobs", s.require(CapJobsRead, s.handleJobs))
	s.mux.HandleFunc("GET /v1/jobs/{id}", s.require(CapJobsRead, s.handleJob))
	s.mux.HandleFunc("GET /v1/jobs/{id}/logs", s.require(CapJobsRead, s.handleJobLogs))
	s.mux.HandleFunc("GET /v1/audit", s.require(CapAuditRead, s.handleAudit))
	s.mux.HandleFunc("GET /v1/secrets", s.require(CapSecretsAdmin, s.handleSecretList))
	s.mux.HandleFunc("POST /v1/secrets", s.require("", s.handleSecretPut))
	s.mux.HandleFunc("/v1/secrets/", s.require("", s.handleSecretItem))
}

// Listen creates the unix socket with owner-only permissions.
func (s *Server) Listen() error {
	dir := filepath.Dir(s.cfg.Socket)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create socket directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(s.cfg.Socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("socket path %s exists and is not a socket", s.cfg.Socket)
		}
		if err := os.Remove(s.cfg.Socket); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	ln, err := net.Listen("unix", s.cfg.Socket)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", s.cfg.Socket, err)
	}
	if err := os.Chmod(s.cfg.Socket, 0o600); err != nil {
		_ = ln.Close()
		return err
	}
	s.listener = ln
	return nil
}

func (s *Server) Serve() error {
	if s.listener == nil {
		return fmt.Errorf("server is not listening")
	}
	err := s.httpServer.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	_ = os.Remove(s.cfg.Socket)
	return err
}

func (s *Server) SocketPath() string { return s.cfg.Socket }

func peerUID(ctx context.Context) (uint32, bool, error) {
	conn, ok := ctx.Value(connContextKey{}).(net.Conn)
	if !ok {
		return 0, false, fmt.Errorf("no connection")
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false, fmt.Errorf("not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var ucred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, false, err
	}
	if sockErr != nil {
		return 0, false, sockErr
	}
	if ucred == nil {
		return 0, false, fmt.Errorf("no peer credentials")
	}
	return ucred.Uid, true, nil
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, caller CallerConfig)

func (s *Server) require(capability string, next handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid, ok, err := peerUID(r.Context())
		if err != nil || !ok || uid != uint32(os.Getuid()) {
			s.auditDenied("", "peer_denied", r.URL.Path)
			writeError(w, http.StatusForbidden, "peer is not allowed")
			return
		}
		caller, ok := s.authenticate(r)
		if !ok {
			name := strings.TrimSpace(r.Header.Get(HeaderCaller))
			if len(name) > 64 {
				name = name[:64]
			}
			s.auditDenied(name, "auth_denied", r.URL.Path)
			writeError(w, http.StatusUnauthorized, "invalid caller credentials")
			return
		}
		if capability != "" && !caller.Has(capability) {
			s.auditDenied(caller.Name, "capability_denied", r.URL.Path+" ("+capability+")")
			writeError(w, http.StatusForbidden, "missing capability "+capability)
			return
		}
		next(w, r, *caller)
	}
}

func (s *Server) authenticate(r *http.Request) (*CallerConfig, bool) {
	name := strings.TrimSpace(r.Header.Get(HeaderCaller))
	token := r.Header.Get(HeaderToken)
	if name == "" || token == "" {
		return nil, false
	}
	for i := range s.cfg.Callers {
		caller := &s.cfg.Callers[i]
		if caller.Name == name {
			if subtle.ConstantTimeCompare([]byte(caller.token), []byte(token)) == 1 {
				return caller, true
			}
			return nil, false
		}
	}
	return nil, false
}

func (s *Server) auditDenied(caller, action, detail string) {
	_ = s.audit.Append(AuditEntry{Caller: caller, Action: action, Result: "denied", Detail: detail})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	uid, ok, err := peerUID(r.Context())
	if err != nil || !ok || uid != uint32(os.Getuid()) {
		writeError(w, http.StatusForbidden, "peer is not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request, _ CallerConfig) {
	writeJSON(w, http.StatusOK, map[string]any{"services": s.engine.Services()})
}

func (s *Server) handleDeploy(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	var req struct {
		Service string `json:"service"`
		Branch  string `json:"branch"`
		Actor   string `json:"actor"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	job, err := s.engine.StartDeploy(caller, strings.TrimSpace(req.Actor), strings.TrimSpace(req.Service), strings.TrimSpace(req.Branch))
	if err != nil {
		s.handleEngineError(w, caller, OpDeploy, req.Service, req.Branch, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	var req struct {
		Service string `json:"service"`
		Actor   string `json:"actor"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	job, err := s.engine.StartRollback(caller, strings.TrimSpace(req.Actor), strings.TrimSpace(req.Service))
	if err != nil {
		s.handleEngineError(w, caller, OpRollback, req.Service, "", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleUnitOp(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	var req struct {
		Service string `json:"service"`
		Action  string `json:"action"`
		Unit    string `json:"unit"`
		Actor   string `json:"actor"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	job, err := s.engine.StartUnitOp(caller, strings.TrimSpace(req.Actor), strings.TrimSpace(req.Service), strings.TrimSpace(req.Unit), strings.TrimSpace(req.Action))
	if err != nil {
		s.handleEngineError(w, caller, OpUnit, req.Service, "", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleEngineError(w http.ResponseWriter, caller CallerConfig, action, service, branch string, err error) {
	_ = s.audit.Append(AuditEntry{
		Caller: caller.Name, Action: action, Service: service, Branch: branch,
		Result: "rejected", Detail: err.Error(),
	})
	var busy *BusyError
	switch {
	case errors.As(err, &busy):
		writeJSON(w, http.StatusConflict, map[string]string{"error": busy.Error(), "job_id": busy.Active})
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "service not found")
	case errors.Is(err, ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		s.logger.Error("start job failed", "action", action, "service", service, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to start job")
	}
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request, _ CallerConfig) {
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	jobs, err := s.engine.ListJobs(service, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list jobs failed")
		return
	}
	if jobs == nil {
		jobs = []Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request, _ CallerConfig) {
	job, err := s.engine.GetJob(r.PathValue("id"))
	if err != nil {
		writeJobError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleJobLogs(w http.ResponseWriter, r *http.Request, _ CallerConfig) {
	logs, err := s.engine.GetLogs(r.PathValue("id"))
	if err != nil {
		writeJobError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, logs)
}

func writeJobError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "job not found")
	case errors.Is(err, ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "job request failed")
	}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ CallerConfig) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	entries, err := s.audit.List(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read audit log failed")
		return
	}
	if entries == nil {
		entries = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleSecretList(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: "secret_list", Result: "ok"})
	writeJSON(w, http.StatusOK, map[string]any{"secrets": s.secrets.List()})
}

func (s *Server) handleSecretPut(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	var req struct {
		Name        string              `json:"name"`
		Value       string              `json:"value"`
		Permissions map[string][]string `json:"permissions"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if !ValidSecretName(name) {
		s.auditDenied(caller.Name, "secret_update", "invalid name")
		writeError(w, http.StatusBadRequest, "invalid secret name")
		return
	}
	exists := s.secrets.Exists(name)
	action := "secret_create"
	if exists {
		action = "secret_update"
		if !caller.Has(CapSecretsUse) || !s.secrets.Can(caller.Name, name, PermUpdate) {
			s.auditSecretDenied(caller.Name, action, name)
			writeError(w, http.StatusForbidden, "secret update permission required")
			return
		}
		if req.Permissions != nil && !caller.Has(CapSecretsAdmin) {
			s.auditSecretDenied(caller.Name, action, name)
			writeError(w, http.StatusForbidden, "secrets.admin capability required to change permissions")
			return
		}
	} else {
		if !caller.Has(CapSecretsAdmin) {
			s.auditSecretDenied(caller.Name, action, name)
			writeError(w, http.StatusForbidden, "secrets.admin capability required")
			return
		}
	}
	created, err := s.secrets.Put(caller.Name, caller.Has(CapSecretsAdmin), name, req.Value, req.Permissions)
	if err != nil {
		if errors.Is(err, ErrDenied) {
			s.auditSecretDenied(caller.Name, action, name)
			writeError(w, http.StatusForbidden, "permission denied")
			return
		}
		if errors.Is(err, ErrInvalid) {
			_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: action, Secret: name, Result: "error", Detail: err.Error()})
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: action, Secret: name, Result: "error"})
		writeError(w, http.StatusInternalServerError, "secret store write failed")
		return
	}
	_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: action, Secret: name, Result: "ok"})
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"name": name, "created": created})
}

func (s *Server) handleSecretItem(w http.ResponseWriter, r *http.Request, caller CallerConfig) {
	name := strings.TrimPrefix(r.URL.Path, "/v1/secrets/")
	if name == "" || !ValidSecretName(name) {
		writeError(w, http.StatusBadRequest, "invalid secret name")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if !caller.Has(CapSecretsUse) {
			s.auditSecretDenied(caller.Name, "secret_read", name)
			writeError(w, http.StatusForbidden, "secrets.use capability required")
			return
		}
		if !s.secrets.Exists(name) {
			writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		if !s.secrets.Can(caller.Name, name, PermRead) {
			s.auditSecretDenied(caller.Name, "secret_read", name)
			writeError(w, http.StatusForbidden, "secret read permission required")
			return
		}
		value, err := s.secrets.Get(caller.Name, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "secret read failed")
			return
		}
		_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: "secret_read", Secret: name, Result: "ok"})
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"name": name, "value": value})
	case http.MethodDelete:
		if !caller.Has(CapSecretsUse) {
			s.auditSecretDenied(caller.Name, "secret_delete", name)
			writeError(w, http.StatusForbidden, "secrets.use capability required")
			return
		}
		if !s.secrets.Exists(name) {
			writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		if !s.secrets.Can(caller.Name, name, PermDelete) {
			s.auditSecretDenied(caller.Name, "secret_delete", name)
			writeError(w, http.StatusForbidden, "secret delete permission required")
			return
		}
		if err := s.secrets.Delete(caller.Name, name); err != nil {
			if errors.Is(err, ErrDenied) {
				s.auditSecretDenied(caller.Name, "secret_delete", name)
				writeError(w, http.StatusForbidden, "permission denied")
				return
			}
			if errors.Is(err, ErrNotFound) {
				writeError(w, http.StatusNotFound, "secret not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "secret delete failed")
			return
		}
		_ = s.audit.Append(AuditEntry{Caller: caller.Name, Action: "secret_delete", Secret: name, Result: "ok"})
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) auditSecretDenied(caller, action, secret string) {
	_ = s.audit.Append(AuditEntry{Caller: caller, Action: action, Secret: secret, Result: "denied"})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, 1<<20)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("request body must contain one JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
