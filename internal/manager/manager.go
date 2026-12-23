package manager

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/llmkey"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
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

func (m *Manager) serviceDef(name string) (config.ServiceDef, bool) {
	for _, def := range m.cfg.Services {
		if def.Name == name {
			return def, true
		}
	}
	return config.ServiceDef{}, false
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
