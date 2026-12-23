package manager

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

// instanceLock returns the lifecycle lock for one instance.
func (m *Manager) instanceLock(instanceID string) *sync.Mutex {
	m.locksMu.Lock()
	defer m.locksMu.Unlock()
	if m.locks == nil {
		m.locks = make(map[string]*sync.Mutex)
	}
	lock, ok := m.locks[instanceID]
	if !ok {
		lock = &sync.Mutex{}
		m.locks[instanceID] = lock
	}
	return lock
}

func (m *Manager) endpointFor(instanceID string) string {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.endpoints[instanceID]
}

func (m *Manager) cacheEndpoint(instanceID, endpoint string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	m.endpoints[instanceID] = endpoint
}

func (m *Manager) dropEndpoint(instanceID string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	delete(m.endpoints, instanceID)
}

func (m *Manager) cachedToken(instanceID string) string {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.tokens[instanceID]
}

func (m *Manager) cacheToken(instanceID, token string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	m.tokens[instanceID] = token
}

func (m *Manager) dropToken(instanceID string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	delete(m.tokens, instanceID)
}

// dropCached forgets the cached endpoint and launch token of an instance.
func (m *Manager) dropCached(instanceID string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	delete(m.endpoints, instanceID)
	delete(m.tokens, instanceID)
}

func (m *Manager) Acquire(ctx context.Context, userID, serviceName string, trackActive bool) (*Lease, error) {
	def, ok := m.serviceDef(serviceName)
	if !ok {
		return nil, fmt.Errorf("service %q is not configured", serviceName)
	}
	service, err := m.store.GetServiceByName(ctx, serviceName)
	if err != nil {
		return nil, fmt.Errorf("get service: %w", err)
	}
	if !service.Enabled || !def.Enabled {
		return nil, fmt.Errorf("service is disabled")
	}
	instance, err := m.store.GetInstanceByUserService(ctx, userID, service.ID)
	if errors.Is(err, store.ErrNotFound) {
		instance, err = m.createInstance(ctx, userID, service)
	}
	if err != nil {
		return nil, err
	}
	lock := m.instanceLock(instance.ID)
	lock.Lock()
	defer lock.Unlock()
	// Re-read under the lock: a concurrent Acquire may have started the
	// instance, or an admin action may have stopped it, since the lookup.
	instance, err = m.store.GetInstance(ctx, instance.ID)
	if err != nil {
		return nil, err
	}
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return nil, err
	}
	llmKey, err := m.llmKeyForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("resolve LLM key: %w", err)
	}

	endpoint := ""
	if instance.State == string(runtime.StatusRunning) {
		endpoint = m.endpointFor(instance.ID)
	}
	endpoint, err = m.ensureInstanceForLease(ctx, &instance, service, password, llmKey, endpoint)
	if err != nil {
		return nil, err
	}
	m.touchActivity(ctx, instance.ID, false)
	instance.LastActivityAt = time.Now().Unix()
	lease := &Lease{Instance: instance, Endpoint: endpoint, Password: password, Token: m.cachedToken(instance.ID), LLMAPIKey: llmKey, manager: m, tracked: trackActive}
	if trackActive {
		m.activeMu.Lock()
		m.active[instance.ID]++
		m.activeMu.Unlock()
	}
	return lease, nil
}

func (m *Manager) ensureInstanceForLease(ctx context.Context, instance *store.Instance, service store.Service, password, llmKey, endpoint string) (string, error) {
	if endpoint != "" {
		return endpoint, nil
	}
	// The cold start is the expensive lifecycle step (image pull,
	// container create, health check), so it gets its own span.
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.ensure", instance.ID, instance.ServiceID, instance.UserID)
	spec, err := m.specWithKey(spanCtx, *instance, service, password, llmKey)
	if err != nil {
		endSpan(err)
		return "", err
	}
	endpoint, err = m.runtime.Ensure(spanCtx, spec)
	if err != nil {
		endSpan(err)
		m.dropCached(instance.ID)
		_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
		return "", fmt.Errorf("ensure instance: %w", err)
	}
	m.cacheEndpoint(instance.ID, endpoint)
	m.dropToken(instance.ID)
	if err := m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning)); err != nil {
		endSpan(err)
		return "", err
	}
	endSpan(nil)
	instance.State = string(runtime.StatusRunning)
	return endpoint, nil
}

// createInstance provisions the store row of a user's first instance for a
// service.
func (m *Manager) createInstance(ctx context.Context, userID string, service store.Service) (store.Instance, error) {
	id, err := ids.New("ins")
	if err != nil {
		return store.Instance{}, err
	}
	short, err := ids.Short()
	if err != nil {
		return store.Instance{}, err
	}
	password, err := auth.RandomToken(32)
	if err != nil {
		return store.Instance{}, err
	}
	encrypted, err := m.cipher.Encrypt(password)
	if err != nil {
		return store.Instance{}, err
	}
	instance := store.Instance{
		ID: id, UserID: userID, ServiceID: service.ID,
		ContainerName:      "niwari-" + service.Name + "-" + short,
		VolumeName:         "niwari-" + service.Name + "-" + short + "-data",
		NetworkName:        "niwari-" + service.Name + "-" + short + "-net",
		BackendPasswordEnc: encrypted,
		State:              "provisioning",
	}
	created, err := m.store.CreateInstance(ctx, instance)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return m.store.GetInstanceByUserService(ctx, userID, service.ID)
		}
		return store.Instance{}, err
	}
	m.log.Info("instance created", "instance", created.ID, "user", userID, "service", service.Name)
	return created, nil
}

func (l *Lease) EnsureToken(ctx context.Context) (string, error) {
	if l == nil {
		return "", fmt.Errorf("lease is nil")
	}
	if l.Token != "" {
		return l.Token, nil
	}
	l.Token = l.manager.cachedToken(l.Instance.ID)
	if l.Token != "" {
		return l.Token, nil
	}
	spec, err := l.manager.specForInstance(ctx, l.Instance)
	if err != nil {
		return "", err
	}
	token, err := l.manager.runtime.LaunchToken(ctx, spec)
	if err != nil {
		return "", err
	}
	l.manager.cacheToken(l.Instance.ID, token)
	l.Token = token
	return token, nil
}

func (l *Lease) RefreshToken(ctx context.Context) (string, error) {
	if l == nil {
		return "", fmt.Errorf("lease is nil")
	}
	spec, err := l.manager.specForInstance(ctx, l.Instance)
	if err != nil {
		return "", err
	}
	token, err := l.manager.runtime.LaunchToken(ctx, spec)
	if err != nil {
		return "", err
	}
	l.manager.cacheToken(l.Instance.ID, token)
	l.Token = token
	return token, nil
}

// Touch records activity for an instance without leasing it. A
// long-lived event stream calls it periodically: the stream can stay
// open for a whole generation without any other request, and without
// this the idle reaper would stop the instance mid-generation.
func (m *Manager) Touch(ctx context.Context, instanceID string) {
	m.touchActivity(ctx, instanceID, false)
}

func (m *Manager) touchActivity(ctx context.Context, instanceID string, force bool) {
	m.touchMu.Lock()
	defer m.touchMu.Unlock()
	now := time.Now()
	if last, ok := m.lastTouch[instanceID]; ok && !force && now.Sub(last) < 30*time.Second {
		return
	}
	if err := m.store.TouchInstanceActivity(ctx, instanceID, now.Unix()); err != nil {
		m.log.Warn("touch instance activity failed", "instance", instanceID, "error", err)
		return
	}
	m.lastTouch[instanceID] = now
}

func (m *Manager) Invalidate(instanceID string) {
	m.dropCached(instanceID)
}

func (m *Manager) Start(ctx context.Context, instanceID string) error {
	lock := m.instanceLock(instanceID)
	lock.Lock()
	defer lock.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return err
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return err
	}
	spec, err := m.spec(ctx, instance, service, password)
	if err != nil {
		return err
	}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.start", instance.ID, instance.ServiceID, instance.UserID)
	endpoint, err := m.runtime.Ensure(spanCtx, spec)
	endSpan(err)
	if err != nil {
		m.dropCached(instance.ID)
		_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
		return err
	}
	m.cacheEndpoint(instance.ID, endpoint)
	m.dropToken(instance.ID)
	m.touchActivity(ctx, instance.ID, true)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning))
}

func (m *Manager) Stop(ctx context.Context, instanceID string) error {
	lock := m.instanceLock(instanceID)
	lock.Lock()
	defer lock.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	m.activeMu.Lock()
	active := m.active[instance.ID]
	m.activeMu.Unlock()
	if active > 0 {
		return fmt.Errorf("instance has active connections")
	}
	stopCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.stop", instance.ID, instance.ServiceID, instance.UserID)
	err = m.runtime.Stop(stopCtx, instance.ContainerName)
	endSpan(err)
	if err != nil {
		return err
	}
	m.dropCached(instance.ID)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusStopped))
}

func (m *Manager) StopForced(ctx context.Context, instanceID string) error {
	lock := m.instanceLock(instanceID)
	lock.Lock()
	defer lock.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	stopCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.stop", instance.ID, instance.ServiceID, instance.UserID)
	err = m.runtime.Stop(stopCtx, instance.ContainerName)
	endSpan(err)
	if err != nil {
		return err
	}
	m.dropCached(instance.ID)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusStopped))
}

func (m *Manager) Delete(ctx context.Context, instanceID string) error {
	lock := m.instanceLock(instanceID)
	lock.Lock()
	defer lock.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	m.activeMu.Lock()
	active := m.active[instance.ID]
	m.activeMu.Unlock()
	if active > 0 {
		return fmt.Errorf("instance has active connections")
	}
	return m.deleteLocked(ctx, instance)
}

// deleteLocked removes an instance's runtime resources and store row. The
// caller must hold the instance lifecycle lock and must already have verified
// there are no active connections.
func (m *Manager) deleteLocked(ctx context.Context, instance store.Instance) error {
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return err
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return err
	}
	llmKey, keyErr := m.llmKeyForUser(ctx, instance.UserID)
	if keyErr != nil {
		// Removing local resources must not depend on the LLM gateway.
		m.log.Warn("resolve LLM key for delete failed", "user", instance.UserID, "error", keyErr)
		llmKey = ""
	}
	spec, err := m.specWithKey(ctx, instance, service, password, llmKey)
	if err != nil {
		return err
	}
	if err := m.runtime.Delete(ctx, spec); err != nil {
		return err
	}
	m.dropCached(instance.ID)
	m.touchMu.Lock()
	delete(m.lastTouch, instance.ID)
	m.touchMu.Unlock()
	return m.store.DeleteInstance(ctx, instance.ID)
}
