package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

type Manager struct {
	store   *store.DB
	runtime runtime.Runtime
	cipher  *auth.Cipher
	cfg     config.Config
	log     *slog.Logger

	lifecycle sync.Mutex
	activeMu  sync.Mutex
	active    map[string]int
	endpoints map[string]string

	touchMu   sync.Mutex
	lastTouch map[string]time.Time
}

type Lease struct {
	Instance store.Instance
	Endpoint string
	Password string
	manager  *Manager
	tracked  bool
	once     sync.Once
}

func New(db *store.DB, rt runtime.Runtime, cipher *auth.Cipher, cfg config.Config, logger *slog.Logger) *Manager {
	return &Manager{
		store: db, runtime: rt, cipher: cipher, cfg: cfg, log: logger,
		active: make(map[string]int), endpoints: make(map[string]string), lastTouch: make(map[string]time.Time),
	}
}

func (m *Manager) Acquire(ctx context.Context, userID, serviceName string, trackActive bool) (*Lease, error) {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()

	service, err := m.store.GetServiceByName(ctx, serviceName)
	if err != nil {
		return nil, fmt.Errorf("get service: %w", err)
	}
	if !service.Enabled {
		return nil, fmt.Errorf("service is disabled")
	}
	instance, err := m.store.GetInstanceByUserService(ctx, userID, service.ID)
	if errors.Is(err, store.ErrNotFound) {
		instance, err = m.createInstance(ctx, userID, service)
	}
	if err != nil {
		return nil, err
	}
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return nil, err
	}

	endpoint := ""
	if instance.State == string(runtime.StatusRunning) {
		endpoint = m.endpoints[instance.ID]
	}
	if endpoint == "" {
		spec := m.spec(instance, service, password)
		endpoint, err = m.runtime.Ensure(ctx, spec)
		if err != nil {
			delete(m.endpoints, instance.ID)
			_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
			return nil, fmt.Errorf("ensure instance: %w", err)
		}
		m.endpoints[instance.ID] = endpoint
		if err := m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning)); err != nil {
			return nil, err
		}
		instance.State = string(runtime.StatusRunning)
	}
	m.touchActivity(ctx, instance.ID, false)
	instance.LastActivityAt = time.Now().Unix()
	lease := &Lease{Instance: instance, Endpoint: endpoint, Password: password, manager: m, tracked: trackActive}
	if trackActive {
		m.activeMu.Lock()
		m.active[instance.ID]++
		m.activeMu.Unlock()
	}
	return lease, nil
}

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

func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		if !l.tracked {
			return
		}
		l.manager.activeMu.Lock()
		if l.manager.active[l.Instance.ID] > 0 {
			l.manager.active[l.Instance.ID]--
		}
		l.manager.activeMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		l.manager.touchActivity(ctx, l.Instance.ID, false)
	})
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
	m.lifecycle.Lock()
	delete(m.endpoints, instanceID)
	m.lifecycle.Unlock()
}

func (m *Manager) Start(ctx context.Context, instanceID string) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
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
	endpoint, err := m.runtime.Ensure(ctx, m.spec(instance, service, password))
	if err != nil {
		delete(m.endpoints, instance.ID)
		_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
		return err
	}
	m.endpoints[instance.ID] = endpoint
	m.touchActivity(ctx, instance.ID, true)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning))
}

func (m *Manager) Stop(ctx context.Context, instanceID string) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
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
	if err := m.runtime.Stop(ctx, instance.ContainerName); err != nil {
		return err
	}
	delete(m.endpoints, instance.ID)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusStopped))
}

func (m *Manager) StopForced(ctx context.Context, instanceID string) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	if err := m.runtime.Stop(ctx, instance.ContainerName); err != nil {
		return err
	}
	delete(m.endpoints, instance.ID)
	return m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusStopped))
}

func (m *Manager) Delete(ctx context.Context, instanceID string) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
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
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return err
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return err
	}
	if err := m.runtime.Delete(ctx, m.spec(instance, service, password)); err != nil {
		return err
	}
	delete(m.endpoints, instance.ID)
	delete(m.lastTouch, instance.ID)
	return m.store.DeleteInstance(ctx, instance.ID)
}

func (m *Manager) spec(instance store.Instance, service store.Service, password string) runtime.Spec {
	return runtime.Spec{
		InstanceID: instance.ID, UserID: instance.UserID, ServiceID: instance.ServiceID,
		ContainerName: instance.ContainerName, VolumeName: instance.VolumeName, NetworkName: instance.NetworkName,
		Image: service.Image, Port: service.Port, BackendPassword: password,
		LLMBaseURL: m.cfg.LLMBaseURL, LLMAPIKey: m.cfg.LLMAPIKey, LLMModel: m.cfg.LLMModel,
		Memory: m.cfg.Memory, CPUs: m.cfg.CPUs, PIDs: m.cfg.PIDs,
	}
}

func (m *Manager) Reconcile(ctx context.Context) error {
	m.lifecycle.Lock()
	defer m.lifecycle.Unlock()
	instances, err := m.store.ListInstances(ctx, "")
	if err != nil {
		return err
	}
	for _, instance := range instances {
		status, endpoint, err := m.runtime.Inspect(ctx, instance.ContainerName)
		if err != nil {
			m.log.Warn("reconcile inspect failed", "instance", instance.ID, "error", err)
			continue
		}
		if status == runtime.StatusRunning {
			m.endpoints[instance.ID] = endpoint
		} else {
			delete(m.endpoints, instance.ID)
		}
		if err := m.store.UpdateInstanceState(ctx, instance.ID, string(status)); err != nil {
			m.log.Warn("reconcile state update failed", "instance", instance.ID, "error", err)
		}
	}
	return nil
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

func (m *Manager) Health(ctx context.Context, instanceID string) error {
	instance, err := m.store.GetInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return err
	}
	status, endpoint, err := m.runtime.Inspect(ctx, instance.ContainerName)
	if err != nil {
		return err
	}
	if status != runtime.StatusRunning {
		return fmt.Errorf("instance is %s", status)
	}
	target := "http://" + endpoint + "/api/info"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth("opencode", password)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("health check returned %s", resp.Status)
	}
	return nil
}
