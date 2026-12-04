package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mijime-slops/niwari/internal/manager"
	"github.com/mijime-slops/niwari/internal/store"
)

const (
	// shellBodyLimit caps the JSON request, which only carries a command and
	// an optional instance ID. Commands are short; a large body is a mistake
	// or an attempt to make the gateway buffer unrelated data.
	shellBodyLimit = 64 << 10
	// shellMaxOutput caps each captured stream independently. Keeping the cap
	// at the HTTP layer (like passkeyBodyLimit) means the manager and runtime
	// stay generic while a chatty command cannot produce an unbounded
	// response or exhaust gateway memory.
	shellMaxOutput = 1 << 20
)

// shellExecPayload is the POST body accepted by handleShellExec.
type shellExecPayload struct {
	Command    string `json:"command"`
	InstanceID string `json:"instance_id"`
}

// shellExecResponse is the JSON answer for a command that reached the runtime,
// including a timed-out one. Byte counts are not included here: the raw output
// is returned, and the audit row records only its size.
type shellExecResponse struct {
	InstanceID      string `json:"instance_id,omitempty"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	ExitCode        int    `json:"exit_code"`
	StdoutTruncated bool   `json:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated"`
	TimedOut        bool   `json:"timed_out"`
	DurationMS      int64  `json:"duration_ms"`
	Error           string `json:"error,omitempty"`
}

// handleShellExec runs one non-interactive command in the caller's instance
// and returns its captured output. Ownership, the cold start, the active
// connection lease and the timeout all live in Manager.Exec; this handler only
// validates the request, maps manager errors and writes the audit row.
func (s *Server) handleShellExec(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	var payload shellExecPayload
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, shellBodyLimit))
	if err := decoder.Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.invalid_request"))
		return
	}
	if strings.TrimSpace(payload.Command) == "" {
		writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.shell_command_required"))
		return
	}

	outcome, err := s.manager.Exec(r.Context(), manager.ExecRequest{
		UserID:     session.UserID,
		InstanceID: strings.TrimSpace(payload.InstanceID),
		Command:    payload.Command,
		MaxOutput:  shellMaxOutput,
	})
	// Executed is true once the runtime was asked to run the command, even if
	// it then failed or timed out. Those attempts are the ones worth auditing.
	if outcome.Executed {
		s.auditShellExec(r.Context(), session.UserID, outcome)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, s.tr(r, "error.shell_instance_not_found"))
		case errors.Is(err, manager.ErrInstanceSelectorRequired):
			writeJSONError(w, http.StatusBadRequest, s.tr(r, "error.shell_instance_required"))
		case outcome.TimedOut:
			s.log.Warn("shell command timed out", "user", session.UserID, "instance", outcome.Instance.ID)
			writeJSONValue(w, http.StatusGatewayTimeout, s.shellExecResponse(outcome, s.tr(r, "error.shell_timeout")))
		default:
			s.log.Warn("shell command failed", "user", session.UserID, "instance", outcome.Instance.ID, "error", err)
			writeJSONError(w, http.StatusBadGateway, s.tr(r, "error.shell_failed"))
		}
		return
	}
	writeJSONValue(w, http.StatusOK, s.shellExecResponse(outcome, ""))
}

func (s *Server) shellExecResponse(outcome manager.ExecOutcome, message string) shellExecResponse {
	return shellExecResponse{
		InstanceID:      outcome.Instance.ID,
		Stdout:          string(outcome.Result.Stdout),
		Stderr:          string(outcome.Result.Stderr),
		ExitCode:        outcome.Result.ExitCode,
		StdoutTruncated: outcome.Result.StdoutTruncated,
		StderrTruncated: outcome.Result.StderrTruncated,
		TimedOut:        outcome.TimedOut,
		DurationMS:      outcome.Duration.Milliseconds(),
		Error:           message,
	}
}

// auditShellExec records the command, its exit status, how long it took and
// the captured byte counts. The output itself is deliberately not stored:
// audit rows are long-lived and readable by administrators, while command
// output can contain credentials or other secrets and is often large.
func (s *Server) auditShellExec(ctx context.Context, actorID string, outcome manager.ExecOutcome) {
	detail := fmt.Sprintf("command=%q; exit_code=%d; duration_ms=%d; stdout_bytes=%d; stderr_bytes=%d; timed_out=%t",
		outcome.Command, outcome.Result.ExitCode, outcome.Duration.Milliseconds(),
		len(outcome.Result.Stdout), len(outcome.Result.Stderr), outcome.TimedOut)
	if err := s.audit(ctx, actorID, "shell_exec", outcome.Instance.ID, s.instanceAuditTarget(ctx, outcome.Instance.ID), detail); err != nil {
		// Auditing must not turn a completed command into a failed request;
		// other handlers log audit write failures and continue.
		s.log.Warn("write shell exec audit entry failed", "user", actorID, "instance", outcome.Instance.ID, "error", err)
	}
}
