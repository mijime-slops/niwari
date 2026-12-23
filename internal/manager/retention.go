package manager

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

func (m *Manager) Reconcile(ctx context.Context) error {
	instances, err := m.store.ListInstances(ctx, "")
	if err != nil {
		return err
	}
	for _, instance := range instances {
		m.reconcileInstance(ctx, instance)
	}
	return nil
}

func (m *Manager) reconcileInstance(ctx context.Context, instance store.Instance) {
	lock := m.instanceLock(instance.ID)
	lock.Lock()
	defer lock.Unlock()
	status, endpoint, err := m.runtime.Inspect(ctx, instance.ContainerName)
	if err != nil {
		m.log.Warn("reconcile inspect failed", "instance", instance.ID, "error", err)
		return
	}
	if status == runtime.StatusRunning {
		password, decryptErr := m.cipher.Decrypt(instance.BackendPasswordEnc)
		service, serviceErr := m.store.GetService(ctx, instance.ServiceID)
		if decryptErr != nil || serviceErr != nil {
			m.dropEndpoint(instance.ID)
		} else if spec, specErr := m.spec(ctx, instance, service, password); specErr != nil {
			m.log.Warn("reconcile spec check failed", "instance", instance.ID, "error", specErr)
			m.dropEndpoint(instance.ID)
		} else if matches, matchErr := m.runtime.Matches(ctx, spec); matchErr != nil {
			m.log.Warn("reconcile spec check failed", "instance", instance.ID, "error", matchErr)
			m.dropEndpoint(instance.ID)
		} else if matches {
			m.cacheEndpoint(instance.ID, endpoint)
		} else {
			m.dropEndpoint(instance.ID)
		}
	} else {
		m.dropEndpoint(instance.ID)
	}
	m.dropToken(instance.ID)
	if err := m.store.UpdateInstanceState(ctx, instance.ID, string(status)); err != nil {
		m.log.Warn("reconcile state update failed", "instance", instance.ID, "error", err)
	}
}

func (m *Manager) RunIdleReaper(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.reapOnce(ctx)
		}
	}
}

func (m *Manager) reapOnce(ctx context.Context) {
	instances, err := m.store.ListInstances(ctx, string(runtime.StatusRunning))
	if err != nil {
		m.log.Warn("idle reaper list failed", "error", err)
		return
	}
	now := time.Now().Unix()
	for _, instance := range instances {
		service, err := m.store.GetService(ctx, instance.ServiceID)
		if err != nil {
			continue
		}
		if now-instance.LastActivityAt < int64(service.IdleTimeoutSecond) {
			continue
		}
		m.activeMu.Lock()
		active := m.active[instance.ID]
		m.activeMu.Unlock()
		if active > 0 {
			continue
		}
		if err := m.Stop(ctx, instance.ID); err != nil {
			m.log.Warn("idle stop failed", "instance", instance.ID, "error", err)
			continue
		}
		m.log.Info("instance stopped after inactivity", "instance", instance.ID, "idle_seconds", now-instance.LastActivityAt)
	}
}

// RunStoppedRetention periodically deletes containers that have stayed in the
// stopped state longer than the configured retention period. A non-positive
// retention disables deletion entirely.
func (m *Manager) RunStoppedRetention(ctx context.Context) {
	if m.cfg.StoppedRetention <= 0 {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.retentionOnce(ctx)
		}
	}
}

// stoppedAtUnix returns the recorded stop time, falling back to the last
// state update for rows created before the stopped_at column existed.
func stoppedAtUnix(instance store.Instance) int64 {
	if instance.StoppedAt > 0 {
		return instance.StoppedAt
	}
	return instance.UpdatedAt
}

func retentionExpired(instance store.Instance, now time.Time, retention time.Duration) bool {
	stoppedAt := stoppedAtUnix(instance)
	if stoppedAt <= 0 {
		return false
	}
	return !time.Unix(stoppedAt, 0).Add(retention).After(now)
}

func (m *Manager) retentionOnce(ctx context.Context) {
	retention := m.cfg.StoppedRetention
	if retention <= 0 {
		return
	}
	instances, err := m.store.ListInstances(ctx, string(runtime.StatusStopped))
	if err != nil {
		m.log.Warn("stopped container retention list failed", "error", err)
		return
	}
	now := time.Now()
	for _, instance := range instances {
		if !retentionExpired(instance, now, retention) {
			continue
		}
		deleted, err := m.deleteExpiredStopped(ctx, instance.ID, retention)
		if err != nil {
			m.log.Warn("stopped container retention delete failed", "instance", instance.ID, "error", err)
			continue
		}
		if !deleted {
			continue
		}
		m.log.Info("stopped container deleted after retention", "instance", instance.ID, "stopped_at", stoppedAtUnix(instance), "retention", retention.String())
	}
}

// deleteExpiredStopped re-checks state, active connections and expiry under
// the instance lock so a concurrent access that restarted the container is
// never deleted. Failures leave the instance row intact so the next sweep
// retries the deletion.
func (m *Manager) deleteExpiredStopped(ctx context.Context, instanceID string, retention time.Duration) (bool, error) {
	lock := m.instanceLock(instanceID)
	lock.Lock()
	defer lock.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if instance.State != string(runtime.StatusStopped) {
		return false, nil
	}
	if !retentionExpired(instance, time.Now(), retention) {
		return false, nil
	}
	m.activeMu.Lock()
	active := m.active[instance.ID]
	m.activeMu.Unlock()
	if active > 0 {
		return false, nil
	}
	targetName := ""
	if view, viewErr := m.store.GetInstanceView(ctx, instance.ID); viewErr == nil {
		targetName = view.Username + " / " + view.Service
	}
	stoppedAt := stoppedAtUnix(instance)
	if err := m.deleteLocked(ctx, instance); err != nil {
		return false, err
	}
	if err := m.auditRetentionDelete(ctx, instance, targetName, stoppedAt, retention); err != nil {
		// The deletion already happened; an audit write failure must not
		// make the next sweep retry a delete that can no longer succeed.
		m.log.Warn("write retention delete audit entry failed", "instance", instance.ID, "error", err)
	}
	return true, nil
}

func (m *Manager) auditRetentionDelete(ctx context.Context, instance store.Instance, targetName string, stoppedAt int64, retention time.Duration) error {
	id, err := ids.New("aud")
	if err != nil {
		return err
	}
	detail := fmt.Sprintf("reason=stopped_retention stopped_at=%d retention=%s container=%s volume=%s",
		stoppedAt, retention.String(), instance.ContainerName, instance.VolumeName)
	return m.store.AddAudit(ctx, store.AuditLog{
		ID:         id,
		Action:     "instance_retention_delete",
		Target:     instance.ID,
		TargetName: targetName,
		Detail:     detail,
	})
}
