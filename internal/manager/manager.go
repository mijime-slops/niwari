package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
	"github.com/mijime-slops/niwari/internal/telemetry"
)

type Manager struct {
	store   *store.DB
	runtime runtime.Runtime
	cipher  *auth.Cipher
	cfg     config.Config
	keys    llmkey.Provider
	log     *slog.Logger

	// locks holds one lifecycle lock per instance, so a slow cold start
	// for one instance does not stall every other user. Entries are never
	// removed: instance IDs are never reused, and the map stays bounded
	// by the number of instances ever created.
	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
	// stateMu guards endpoints and tokens. It is a leaf lock, held only
	// for map access and never across store or runtime calls.
	stateMu   sync.Mutex
	activeMu  sync.Mutex
	active    map[string]int
	endpoints map[string]string
	tokens    map[string]string

	touchMu   sync.Mutex
	lastTouch map[string]time.Time
}

type Lease struct {
	Instance  store.Instance
	Endpoint  string
	Password  string
	Token     string
	LLMAPIKey string
	manager   *Manager
	tracked   bool
	once      sync.Once
}

// ErrInstanceSelectorRequired means the user owns more than one instance and
// none of them corresponds to their default service, so the caller must name
// the instance explicitly.
var ErrInstanceSelectorRequired = errors.New("instance selector required")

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

func New(db *store.DB, rt runtime.Runtime, cipher *auth.Cipher, cfg config.Config, logger *slog.Logger) *Manager {
	return NewWithKeys(db, rt, cipher, cfg, llmkey.Shared{Key: cfg.LLMAPIKey}, logger)
}

// NewWithKeys builds a manager that resolves each user's LLM credential
// through the supplied provider.
func NewWithKeys(db *store.DB, rt runtime.Runtime, cipher *auth.Cipher, cfg config.Config, keys llmkey.Provider, logger *slog.Logger) *Manager {
	if keys == nil {
		keys = llmkey.Shared{Key: cfg.LLMAPIKey}
	}
	return &Manager{
		store: db, runtime: rt, cipher: cipher, cfg: cfg, keys: keys, log: logger,
		locks: make(map[string]*sync.Mutex), active: make(map[string]int), endpoints: make(map[string]string), tokens: make(map[string]string), lastTouch: make(map[string]time.Time),
	}
}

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

// DisableLLMKey switches the user's gateway credential off.
func (m *Manager) DisableLLMKey(ctx context.Context, userID string) error {
	return m.keys.DisableUser(ctx, userID)
}

// DeleteLLMKey permanently revokes the user's gateway credential. Providers
// that share one key for everybody (Shared) treat this as a no-op, so callers
// can run the same deletion flow in every mode.
func (m *Manager) DeleteLLMKey(ctx context.Context, userID string) error {
	return m.keys.DeleteUser(ctx, userID)
}

// EnableLLMKey switches the user's gateway credential back on.
func (m *Manager) EnableLLMKey(ctx context.Context, userID string) error {
	return m.keys.EnableUser(ctx, userID)
}

// UserBudget reports what the user's own LLM credential may still spend this
// period, when the provider supports it. Shared-mode deployments report
// nothing and the caller omits the display.
func (m *Manager) UserBudget(ctx context.Context, userID string) (llmkey.KeyBudget, bool) {
	provider, ok := m.keys.(llmkey.BudgetProvider)
	if !ok || m.cfg.LLMBaseURL == "" {
		return llmkey.KeyBudget{}, false
	}
	budget, err := provider.KeyBudget(ctx, userID)
	if err != nil {
		m.log.Warn("read user LLM budget failed", "user", userID, "error", err)
		return llmkey.KeyBudget{}, false
	}
	return budget, true
}

// DashboardConfig reports the backend administration UI. The bool is false
// when the provider does not expose a dashboard or its origin cannot be
// resolved; in the latter case the returned Dashboard keeps the configured
// address so the caller can distinguish "disabled" from "misconfigured" and
// fail startup as before.
func (m *Manager) DashboardConfig() (llmkey.Dashboard, bool) {
	provider, ok := m.keys.(llmkey.DashboardProvider)
	if !ok {
		return llmkey.Dashboard{}, false
	}
	dashboard, err := provider.DashboardConfig()
	if err != nil {
		m.log.Warn("read LLM dashboard config failed", "error", err)
		if dashboard.Addr == "" {
			dashboard.Addr = m.cfg.OtariProxyAddr
		}
		return dashboard, false
	}
	return dashboard, true
}

// DashboardCredential returns the backend sign-in credential used for the
// dashboard proxy's invisible operator sign-in.
func (m *Manager) DashboardCredential() map[string]any {
	provider, ok := m.keys.(llmkey.DashboardProvider)
	if !ok {
		return nil
	}
	return provider.DashboardCredential()
}

func (m *Manager) serviceDef(name string) (config.ServiceDef, bool) {
	for _, def := range m.cfg.Services {
		if def.Name == name {
			return def, true
		}
	}
	return config.ServiceDef{}, false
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
	if endpoint == "" {
		// The cold start is the expensive lifecycle step (image pull,
		// container create, health check), so it gets its own span.
		spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.ensure", instance.ID, instance.ServiceID, instance.UserID)
		spec, err := m.specWithKey(spanCtx, instance, service, password, llmKey)
		if err != nil {
			endSpan(err)
			return nil, err
		}
		endpoint, err = m.runtime.Ensure(spanCtx, spec)
		if err != nil {
			endSpan(err)
			m.dropCached(instance.ID)
			_ = m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusFailed))
			return nil, fmt.Errorf("ensure instance: %w", err)
		}
		m.cacheEndpoint(instance.ID, endpoint)
		m.dropToken(instance.ID)
		if err := m.store.UpdateInstanceState(ctx, instance.ID, string(runtime.StatusRunning)); err != nil {
			endSpan(err)
			return nil, err
		}
		endSpan(nil)
		instance.State = string(runtime.StatusRunning)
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

// Exec resolves a user-owned instance, makes sure it is running through the
// same Ensure path Acquire uses, and then runs command through the runtime.
// Ownership is enforced here rather than in the handler so every caller goes
// through the same check. Another user's instance is reported as not found,
// matching the passkey handlers' convention for resources that are not the
// caller's.
func (m *Manager) Exec(ctx context.Context, req ExecRequest) (ExecOutcome, error) {
	instance, service, err := m.resolveExecInstance(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return ExecOutcome{}, err
	}
	outcome := ExecOutcome{Instance: instance, Service: service, Command: req.Command}

	// Hold an active-connection slot across the cold start and the command.
	// The idle reaper and Stop treat it like a proxied request, so they cannot
	// stop the container midway through an execution.
	lease := &Lease{Instance: instance, manager: m, tracked: true}
	m.activeMu.Lock()
	m.active[instance.ID]++
	m.activeMu.Unlock()
	defer lease.Release()

	instance, err = m.ensureExecInstance(ctx, instance, service)
	if err != nil {
		return outcome, err
	}
	outcome.Instance = instance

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

// resolveExecInstance applies the default-instance rule: an explicit ID must
// belong to the user; without one, a single instance is used, otherwise the
// user's default root service (falling back to the gateway's root_default) is
// tried, and anything still ambiguous requires a selector.
func (m *Manager) resolveExecInstance(ctx context.Context, userID, instanceID string) (store.Instance, store.Service, error) {
	if instanceID != "" {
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

func (m *Manager) llmKeyForUser(ctx context.Context, userID string) (string, error) {
	if m.cfg.LLMBaseURL == "" {
		return "", nil
	}
	return m.keys.KeyForUser(ctx, userID)
}

func (m *Manager) spec(ctx context.Context, instance store.Instance, service store.Service, password string) (runtime.Spec, error) {
	llmKey, err := m.llmKeyForUser(ctx, instance.UserID)
	if err != nil {
		return runtime.Spec{}, fmt.Errorf("resolve LLM key for user %s: %w", instance.UserID, err)
	}
	return m.specWithKey(ctx, instance, service, password, llmKey)
}

func (m *Manager) specWithKey(ctx context.Context, instance store.Instance, service store.Service, password, llmKey string) (runtime.Spec, error) {
	def, ok := m.serviceDef(service.Name)
	if !ok {
		return runtime.Spec{}, fmt.Errorf("service %q is not configured", service.Name)
	}
	configFiles := make([]runtime.ConfigFile, 0, len(def.ConfigFiles))
	data := config.ConfigFileData{
		InstanceID:      instance.ID,
		LLMBaseURL:      m.cfg.LLMBaseURL,
		LLMAPIKey:       llmKey,
		LLMModel:        m.cfg.LLMModel,
		LLMModels:       m.cfg.LLMModels,
		LLMProviderName: m.cfg.LLMProviderName(),
	}
	for _, file := range def.ConfigFiles {
		content, err := file.Render(data)
		if err != nil {
			return runtime.Spec{}, fmt.Errorf("service %s: %w", service.Name, err)
		}
		configFiles = append(configFiles, runtime.ConfigFile{Target: file.Target, Content: content})
	}
	mounts := make([]runtime.Mount, 0, len(def.Mounts))
	for _, mount := range def.Mounts {
		mounts = append(mounts, runtime.Mount{Host: mount.Host, Target: mount.Target})
	}
	env := make(map[string]string, len(def.Env)+1)
	for key, value := range def.Env {
		env[key] = value
	}
	if llmKey != "" {
		env["NIWARI_LLM_API_KEY"] = llmKey
	}
	return runtime.Spec{
		InstanceID: instance.ID, UserID: instance.UserID, ServiceID: instance.ServiceID, ServiceName: service.Name,
		ContainerName: instance.ContainerName, VolumeName: instance.VolumeName, NetworkName: instance.NetworkName,
		Image: service.Image, Port: service.Port, BackendPassword: password,
		ServicePath: def.Path, ServiceAuth: def.Auth,
		HealthMethod: def.HealthMethod, HealthPath: def.HealthPath, HealthAuth: def.HealthAuth,
		TokenPattern: def.TokenPattern, Command: def.Command, Env: env, Workdir: def.Workdir,
		TmpExec:     def.TmpExec,
		ConfigFiles: configFiles, Mounts: mounts,
		LLMBaseURL: m.cfg.LLMBaseURL, LLMAPIKey: llmKey, LLMModel: m.cfg.LLMModel, LLMModels: m.cfg.LLMModels,
		LLMProviderName:         m.cfg.LLMProviderName(),
		OpenCodeWorktreeDir:     m.cfg.OpenCodeWorktreeDir,
		OpenCodeDisableTerminal: m.cfg.OpenCodeDisableTerminal,
		BaseURL:                 m.cfg.BaseURL, ConfigDir: filepath.Join(filepath.Dir(m.cfg.DBPath), "instances", instance.ID), SharedDir: m.cfg.SharedDir,
		Memory: m.cfg.Memory, CPUs: m.cfg.CPUs, PIDs: m.cfg.PIDs,
	}, nil
}

// specForInstance rebuilds the runtime spec for an existing instance.
func (m *Manager) specForInstance(ctx context.Context, instance store.Instance) (runtime.Spec, error) {
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return runtime.Spec{}, err
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return runtime.Spec{}, err
	}
	return m.spec(ctx, instance, service, password)
}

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
