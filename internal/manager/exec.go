package manager

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

// ExecRequest describes one non-interactive command for a user's instance.
// InstanceID is optional: a user with a single instance, or whose default
// service has an instance, may omit it.
type ExecRequest struct {
	UserID     string
	InstanceID string
	Command    string
	Timeout    time.Duration
	MaxOutput  int
}

// ExecOutcome carries the resolved instance plus the command result and the
// time it took. Executed is false when the request failed before the runtime
// was asked to run anything (for example a failed cold start), so callers know
// whether an audit record belongs to an execution attempt.
type ExecOutcome struct {
	Instance store.Instance
	Service  store.Service
	Command  string
	Result   runtime.ExecResult
	Executed bool
	TimedOut bool
	Duration time.Duration
}

// Exec resolves a user-owned instance, makes sure it is running through the
// same Ensure path Acquire uses, and then runs command through the runtime.
// Ownership is enforced here rather than in the handler so every caller goes
// through the same check. Another user's instance is reported as not found,
// matching the passkey handlers' convention for resources that are not the
// caller's.
func (m *Manager) Exec(ctx context.Context, req ExecRequest) (ExecOutcome, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		// On a failed cold start the resolved instance is still reported so
		// the caller's error log can name the container.
		return ExecOutcome{Instance: instance, Service: service, Command: req.Command}, err
	}
	defer lease.Release()
	outcome := ExecOutcome{Instance: instance, Service: service, Command: req.Command}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = m.cfg.ShellTimeout
	}
	execCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	spanCtx, endSpan := telemetry.StartInstanceSpan(execCtx, "niwari.instance.exec", instance.ID, instance.ServiceID, instance.UserID)
	start := time.Now()
	outcome.Executed = true
	result, err := m.runtime.Exec(spanCtx, instance.ContainerName, req.Command, req.MaxOutput)
	outcome.Duration = time.Since(start)
	outcome.Result = result
	endSpan(err)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			outcome.TimedOut = true
		}
		return outcome, err
	}
	return outcome, nil
}

// beginInstanceOp resolves the caller's instance for a direct instance
// operation (shell exec, file transfer), makes sure it is running, and
// returns an active-connection lease the caller must release. The lease
// spans the cold start and the operation itself so the idle reaper and
// Stop cannot tear the container down midway.
func (m *Manager) beginInstanceOp(ctx context.Context, userID, instanceID string) (store.Instance, store.Service, *Lease, error) {
	instance, service, err := m.resolveExecInstance(ctx, userID, instanceID)
	if err != nil {
		return store.Instance{}, store.Service{}, nil, err
	}
	lease := &Lease{Instance: instance, manager: m, tracked: true}
	m.activeMu.Lock()
	m.active[instance.ID]++
	m.activeMu.Unlock()
	instance, err = m.ensureExecInstance(ctx, instance, service)
	if err != nil {
		lease.Release()
		return instance, service, nil, err
	}
	return instance, service, lease, nil
}

// resolveExecInstance applies the default-instance rule: an explicit ID must
// belong to the user; without one, a single instance is used, otherwise the
// user's default root service (falling back to the gateway's root_default) is
// tried, and anything still ambiguous requires a selector.
func (m *Manager) resolveExecInstance(ctx context.Context, userID, instanceID string) (store.Instance, store.Service, error) {
	if instanceID != "" {
		return m.resolveExplicitExecInstance(ctx, userID, instanceID)
	}

	instances, err := m.store.ListInstancesByUser(ctx, userID)
	if err != nil {
		return store.Instance{}, store.Service{}, err
	}
	if len(instances) == 0 {
		return store.Instance{}, store.Service{}, store.ErrNotFound
	}
	if len(instances) == 1 {
		service, err := m.store.GetService(ctx, instances[0].ServiceID)
		if err != nil {
			return store.Instance{}, store.Service{}, err
		}
		return instances[0], service, nil
	}
	return m.resolveDefaultExecInstance(ctx, userID, instances)
}

func (m *Manager) resolveExplicitExecInstance(ctx context.Context, userID, instanceID string) (store.Instance, store.Service, error) {
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return store.Instance{}, store.Service{}, err
	}
	if instance.UserID != userID {
		// Do not reveal whether somebody else's instance exists.
		return store.Instance{}, store.Service{}, store.ErrNotFound
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return store.Instance{}, store.Service{}, err
	}
	return instance, service, nil
}

func (m *Manager) resolveDefaultExecInstance(ctx context.Context, userID string, instances []store.Instance) (store.Instance, store.Service, error) {
	defaultService := ""
	if user, err := m.store.GetUser(ctx, userID); err == nil {
		defaultService = user.DefaultRoot
	}
	if defaultService == "" {
		if def, ok := m.cfg.DefaultRoot(); ok {
			defaultService = def.Name
		}
	}
	if defaultService != "" {
		for _, instance := range instances {
			service, err := m.store.GetService(ctx, instance.ServiceID)
			if err != nil {
				continue
			}
			if service.Name == defaultService {
				return instance, service, nil
			}
		}
	}
	return store.Instance{}, store.Service{}, ErrInstanceSelectorRequired
}

// ensureExecInstance starts a stopped instance through the existing runtime
// Ensure path, mirroring Acquire's on-demand behavior. Callers already hold an
// active-connection slot, so the lock is only needed for the lifecycle step.
func (m *Manager) ensureExecInstance(ctx context.Context, instance store.Instance, service store.Service) (store.Instance, error) {
	lock := m.instanceLock(instance.ID)
	lock.Lock()
	defer lock.Unlock()

	instance, err := m.store.GetInstance(ctx, instance.ID)
	if err != nil {
		return instance, err
	}
	if instance.State == string(runtime.StatusRunning) {
		return instance, nil
	}
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return instance, err
	}
	spec, err := m.spec(ctx, instance, service, password)
	if err != nil {
		return instance, err
	}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.ensure", instance.ID, instance.ServiceID, instance.UserID)
	endpoint, err := m.runtime.Ensure(spanCtx, spec)
	endSpan(err)
	if err != nil {
		m.dropCached(instance.ID)
		_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
		return instance, fmt.Errorf("ensure instance: %w", err)
	}
	m.cacheEndpoint(instance.ID, endpoint)
	m.dropToken(instance.ID)
	m.touchActivity(ctx, instance.ID, true)
	if err := m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning)); err != nil {
		return instance, err
	}
	instance.State = string(runtime.StatusRunning)
	return instance, nil
}
