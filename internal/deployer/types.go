package deployer

import (
	"errors"
	"fmt"
	"time"
)

// Caller capabilities. A caller is identified by a name and a token stored in
// a 0600 host file. Capabilities gate API families; per-secret ACLs gate
// individual secret operations.
const (
	CapDeploy       = "deploy"
	CapRollback     = "rollback"
	CapJobsRead     = "jobs.read"
	CapUnitControl  = "unit.control"
	CapSecretsAdmin = "secrets.admin"
	CapSecretsUse   = "secrets.use"
	CapAuditRead    = "audit.read"
)

// Secret permission actions.
const (
	PermRead   = "read"
	PermUpdate = "update"
	PermDelete = "delete"
)

// Job statuses.
const (
	JobQueued      = "queued"
	JobRunning     = "running"
	JobSucceeded   = "succeeded"
	JobFailed      = "failed"
	JobRolledBack  = "rolled_back"
	JobInterrupted = "interrupted"
)

// Job operations.
const (
	OpDeploy   = "deploy"
	OpRollback = "rollback"
	OpUnit     = "unit"
)

// Fixed systemd user unit actions a manifest may allow.
const (
	UnitRestart = "restart"
	UnitStart   = "start"
	UnitStop    = "stop"
	UnitStatus  = "status"
)

var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
	ErrDenied   = errors.New("permission denied")
)

// BusyError reports that a service or its repository already has an active
// job. Active is the ID of the job holding the lock.
type BusyError struct {
	Service string
	Active  string
}

func (e *BusyError) Error() string {
	return fmt.Sprintf("service %s is busy with job %s", e.Service, e.Active)
}

// Job is the persisted state of one asynchronous deploy or rollback.
type Job struct {
	ID             string `json:"id"`
	Operation      string `json:"operation"`
	Service        string `json:"service"`
	Branch         string `json:"branch,omitempty"`
	Unit           string `json:"unit,omitempty"`
	Action         string `json:"action,omitempty"`
	Actor          string `json:"actor"`
	Caller         string `json:"caller"`
	Status         string `json:"status"`
	Step           string `json:"step,omitempty"`
	CommitBefore   string `json:"commit_before,omitempty"`
	CommitAfter    string `json:"commit_after,omitempty"`
	RollbackCommit string `json:"rollback_commit,omitempty"`
	RolledBack     bool   `json:"rolled_back,omitempty"`
	Output         string `json:"output,omitempty"`
	Error          string `json:"error,omitempty"`
	CreatedAt      int64  `json:"created_at"`
	StartedAt      int64  `json:"started_at,omitempty"`
	FinishedAt     int64  `json:"finished_at,omitempty"`
}

func (j *Job) Terminal() bool {
	switch j.Status {
	case JobSucceeded, JobFailed, JobRolledBack, JobInterrupted:
		return true
	}
	return false
}

// ServiceInfo is the non-secret view of a manifest returned to callers.
type ServiceInfo struct {
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	TargetBranch string   `json:"target_branch"`
	Unit         string   `json:"unit"`
	Units        []string `json:"units"`
	Operations   []string `json:"operations"`
	Rollback     string   `json:"rollback"`
}

// SecretMetadata describes a secret without its value.
type SecretMetadata struct {
	Name        string              `json:"name"`
	Permissions map[string][]string `json:"permissions"`
	CreatedAt   int64               `json:"created_at"`
	UpdatedAt   int64               `json:"updated_at"`
	UpdatedBy   string              `json:"updated_by,omitempty"`
}

// AuditEntry is one line in the deployer audit log. Secret values must never
// be placed in any field.
type AuditEntry struct {
	Time    int64  `json:"time"`
	Caller  string `json:"caller,omitempty"`
	Actor   string `json:"actor,omitempty"`
	Action  string `json:"action"`
	Service string `json:"service,omitempty"`
	Branch  string `json:"branch,omitempty"`
	JobID   string `json:"job_id,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Result  string `json:"result"`
	Detail  string `json:"detail,omitempty"`
}

func nowUnix() int64 { return time.Now().Unix() }

// ValidUnitAction reports whether action is one of the fixed systemd user
// unit actions a manifest may allow.
func ValidUnitAction(action string) bool {
	switch action {
	case UnitRestart, UnitStart, UnitStop, UnitStatus:
		return true
	}
	return false
}
