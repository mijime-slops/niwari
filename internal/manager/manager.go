package manager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/secretproxy"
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
	// secretProxy supplies per-user proxy URLs and the CA certificate for
	// containers. nil keeps the secret proxy feature disconnected.
	secretProxy *secretproxy.Service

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

// SetSecretProxy connects the running niwac proxy so new container specs
// receive its per-user URL, CA and justification. Call it before serving.
func (m *Manager) SetSecretProxy(proxy *secretproxy.Service) {
	m.secretProxy = proxy
}

// EncryptSecret seals a registered secret value with the gateway master key.
// Only ciphertext is stored; the plaintext is never returned to a client.
func (m *Manager) EncryptSecret(value string) (string, error) {
	return m.cipher.Encrypt(value)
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

// SyncLLMUserBudget applies a per-user budget change to the gateway backend
// immediately when the provider supports it. Providers without a management
// API no-op; Otari also retries lazily on the user's next key lookup.
func (m *Manager) SyncLLMUserBudget(ctx context.Context, userID string) error {
	provider, ok := m.keys.(llmkey.BudgetSyncProvider)
	if !ok {
		return nil
	}
	return provider.SyncBudget(ctx, userID)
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

// DashboardCredential returns the backend sign-in credential used for the
// Otari dashboard service's invisible operator sign-in.
func (m *Manager) DashboardCredential() map[string]any {
	provider, ok := m.keys.(llmkey.CredentialProvider)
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

// transferDir is the only container path the transfer file API exposes. It
// lives on the instance volume (/data) and therefore survives container
// recreation, while the workspace itself stays out of reach.
const transferDir = "/data/transfer"

func transferPath(name string) string { return transferDir + "/" + name }

// TransferRequest selects an instance and a file for the transfer API. The
// name has already passed the handler's validation by the time it gets
// here; the path is assembled in one place so no caller can smuggle a
// separator into it.
type TransferRequest struct {
	UserID     string
	InstanceID string
	Name       string
}

// TransferFile is one entry of the transfer directory listing.
type TransferFile struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt int64  `json:"modified_at"`
}

// TransferOutcome carries the resolved instance for error mapping and audit
// rows, plus the operated file and its size where the operation knows it.
type TransferOutcome struct {
	Instance store.Instance
	Service  store.Service
	Name     string
	Size     int64
}

// TransferUpload streams r into the caller's instance as the named file
// under transferDir, overwriting an existing file. The reader is consumed
// by the runtime, so its errors (including a size cap tripping at the HTTP
// layer) surface through the returned error.
func (m *Manager) TransferUpload(ctx context.Context, req TransferRequest, r io.Reader) (TransferOutcome, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service, Name: req.Name}, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service, Name: req.Name}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_upload", instance.ID, instance.ServiceID, instance.UserID)
	err = m.runtime.WriteFile(spanCtx, instance.ContainerName, transferPath(req.Name), r)
	endSpan(err)
	return outcome, err
}

// TransferList lists the regular files in the caller's transfer directory.
func (m *Manager) TransferList(ctx context.Context, req TransferRequest) (TransferOutcome, []TransferFile, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service}, nil, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service}
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_list", instance.ID, instance.ServiceID, instance.UserID)
	files, err := m.runtime.ListFiles(spanCtx, instance.ContainerName, transferDir)
	endSpan(err)
	if err != nil {
		return outcome, nil, err
	}
	entries := make([]TransferFile, 0, len(files))
	for _, file := range files {
		entries = append(entries, TransferFile{Name: file.Name, Size: file.Size, ModifiedAt: file.ModTime})
	}
	return outcome, entries, nil
}

// TransferDelete removes the named file. A missing file is reported as
// runtime.ErrFileNotFound so the handler can distinguish it from a missing
// instance (store.ErrNotFound) when answering 404.
func (m *Manager) TransferDelete(ctx context.Context, req TransferRequest) (TransferOutcome, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return TransferOutcome{Instance: instance, Service: service, Name: req.Name}, err
	}
	defer lease.Release()
	outcome := TransferOutcome{Instance: instance, Service: service, Name: req.Name}
	path := transferPath(req.Name)
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_delete", instance.ID, instance.ServiceID, instance.UserID)
	// The size probe doubles as the existence gate, and lands in the audit
	// row; removing an unreadable file would be surprising, so the probe
	// failure is the operation's failure.
	size, err := m.runtime.FileSize(spanCtx, instance.ContainerName, path)
	if err == nil {
		err = m.runtime.RemoveFile(spanCtx, instance.ContainerName, path)
	}
	endSpan(err)
	if err != nil {
		return outcome, err
	}
	outcome.Size = size
	return outcome, nil
}

// TransferStream is an open download from the transfer directory. Content
// streams the file's bytes; Release must be called once the caller is
// done with it so the instance's active-connection slot is held for the
// whole stream, not just the setup.
type TransferStream struct {
	Outcome TransferOutcome
	Size    int64
	Content io.ReadCloser
	lease   *Lease
}

// Release closes the stream and frees the instance slot.
func (s *TransferStream) Release() {
	if s == nil {
		return
	}
	if s.lease != nil {
		s.lease.Release()
		s.lease = nil
	}
	_ = s.Content.Close()
}

// TransferDownload opens the named file for streaming. The existence probe
// also fixes Size so the response can announce an exact Content-Length; a
// missing file is reported as runtime.ErrFileNotFound.
func (m *Manager) TransferDownload(ctx context.Context, req TransferRequest) (*TransferStream, error) {
	instance, service, lease, err := m.beginInstanceOp(ctx, req.UserID, req.InstanceID)
	if err != nil {
		return nil, err
	}
	path := transferPath(req.Name)
	spanCtx, endSpan := telemetry.StartInstanceSpan(ctx, "niwari.instance.transfer_download", instance.ID, instance.ServiceID, instance.UserID)
	size, err := m.runtime.FileSize(spanCtx, instance.ContainerName, path)
	if err == nil {
		var content io.ReadCloser
		content, err = m.runtime.ReadFile(spanCtx, instance.ContainerName, path)
		if err == nil {
			endSpan(nil)
			return &TransferStream{
				Outcome: TransferOutcome{Instance: instance, Service: service, Name: req.Name, Size: size},
				Size:    size,
				Content: content,
				lease:   lease,
			}, nil
		}
	}
	endSpan(err)
	lease.Release()
	return nil, err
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
	env := make(map[string]string, len(def.Env)+8)
	for key, value := range def.Env {
		env[key] = value
	}
	// Per-user initial environment variables apply to every instance of the
	// user and are injected at container create/start. Reserved gateway keys
	// are skipped even if an older row exists.
	if userEnv, err := m.store.ListUserEnvVars(ctx, instance.UserID); err != nil {
		m.log.Warn("load user initial environment failed", "user", instance.UserID, "error", err)
	} else {
		for _, v := range userEnv {
			if secretproxy.ReservedUserEnvKey(v.Key) || secretproxy.ValidateUserEnvVar(v.Key, v.Value) != nil {
				continue
			}
			env[v.Key] = v.Value
		}
	}
	if llmKey != "" {
		env["NIWARI_LLM_API_KEY"] = llmKey
	}
	if m.secretProxy != nil {
		if proxyURL := m.secretProxy.ClientURL(instance.UserID); proxyURL != "" {
			env["https_proxy"] = proxyURL
			env["HTTPS_PROXY"] = proxyURL
			env["GIT_SSL_CAINFO"] = secretproxy.CAContainerPath
			env["SSL_CERT_FILE"] = secretproxy.CAContainerPath
			env["CURL_CA_BUNDLE"] = secretproxy.CAContainerPath
			env["REQUESTS_CA_BUNDLE"] = secretproxy.CAContainerPath
			env["NODE_EXTRA_CA_CERTS"] = secretproxy.CAContainerPath
			env["NIWAC_CA_FILE"] = secretproxy.CAContainerPath
			// Local loopback services must not be sent through the host
			// proxy; other destinations go through route interception or the
			// configured passthrough allow-list.
			env["no_proxy"] = "localhost,127.0.0.1,::1"
			env["NO_PROXY"] = "localhost,127.0.0.1,::1"
			configFiles = append(configFiles, runtime.ConfigFile{Target: secretproxy.CAContainerPath, Content: string(m.secretProxy.CAPEM()), Mode: 0o644})
		}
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
		LLMNetwork:              m.cfg.LLMNetwork,
		OpenCodeWorktreeDir:     m.cfg.OpenCodeWorktreeDir,
		OpenCodeDisableTerminal: m.cfg.OpenCodeDisableTerminal,
		NiwacBin:                m.cfg.NiwacBin,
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
