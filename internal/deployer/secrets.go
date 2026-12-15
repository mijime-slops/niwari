package deployer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type SecretRecord struct {
	Name        string              `json:"name"`
	Value       string              `json:"value"`
	Permissions map[string][]string `json:"permissions"`
	CreatedAt   int64               `json:"created_at"`
	UpdatedAt   int64               `json:"updated_at"`
	UpdatedBy   string              `json:"updated_by,omitempty"`
}

type secretFile struct {
	Version int                     `json:"version"`
	Secrets map[string]SecretRecord `json:"secrets"`
}

// SecretStore keeps secret values encrypted at rest with AES-256-GCM. The
// master key lives in stateDir/master.key (0600). Values are only ever
// returned through Get() (explicit per-secret read permission) and are
// otherwise used internally for deployment-time env injection and log
// redaction.
type SecretStore struct {
	mu      sync.RWMutex
	dir     string
	keyPath string
	path    string
	aead    cipher.AEAD
	records map[string]SecretRecord
}

func OpenSecretStore(stateDir string) (*SecretStore, error) {
	if stateDir == "" {
		return nil, fmt.Errorf("state dir is empty")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(stateDir, "master.key")
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &SecretStore{
		dir:     stateDir,
		keyPath: keyPath,
		path:    filepath.Join(stateDir, "secrets.dat"),
		aead:    aead,
		records: make(map[string]SecretRecord),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func loadOrCreateKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path)
	if err == nil {
		if len(key) != 32 {
			return nil, fmt.Errorf("secret store master key must be exactly 32 bytes")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret store master key: %w", err)
	}
	key = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *SecretStore) load() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read secret store: %w", err)
	}
	if len(raw) < s.aead.NonceSize() {
		return fmt.Errorf("secret store is corrupt")
	}
	nonce := raw[:s.aead.NonceSize()]
	ciphertext := raw[s.aead.NonceSize():]
	plain, err := s.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return fmt.Errorf("decrypt secret store: %w", err)
	}
	var sf secretFile
	if err := json.Unmarshal(plain, &sf); err != nil {
		return fmt.Errorf("parse secret store: %w", err)
	}
	if sf.Secrets == nil {
		sf.Secrets = make(map[string]SecretRecord)
	}
	s.records = sf.Secrets
	return nil
}

func (s *SecretStore) saveLocked() error {
	sf := secretFile{Version: 1, Secrets: s.records}
	plain, err := json.Marshal(sf)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ciphertext := s.aead.Seal(nil, nonce, plain, nil)
	out := append(nonce, ciphertext...)
	if err := WriteFileAtomic(s.path, out, 0o600); err != nil {
		return fmt.Errorf("write secret store: %w", err)
	}
	return nil
}

func ValidSecretName(name string) bool {
	return secretNamePattern.MatchString(name)
}

func validPermissionAction(action string) bool {
	switch action {
	case PermRead, PermUpdate, PermDelete:
		return true
	}
	return false
}

func normalizePermissions(perms map[string][]string) (map[string][]string, error) {
	if perms == nil {
		return nil, nil
	}
	out := make(map[string][]string, len(perms))
	for principal, actions := range perms {
		if !callerNamePattern.MatchString(principal) {
			return nil, fmt.Errorf("invalid principal %q", principal)
		}
		seen := make(map[string]bool)
		clean := make([]string, 0, len(actions))
		for _, action := range actions {
			if !validPermissionAction(action) {
				return nil, fmt.Errorf("invalid permission action %q", action)
			}
			if !seen[action] {
				seen[action] = true
				clean = append(clean, action)
			}
		}
		sort.Strings(clean)
		out[principal] = clean
	}
	return out, nil
}

func copyPermissions(perms map[string][]string) map[string][]string {
	out := make(map[string][]string, len(perms))
	for principal, actions := range perms {
		out[principal] = append([]string(nil), actions...)
	}
	return out
}

func (s *SecretStore) Exists(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.records[name]
	return ok
}

// Can reports whether principal holds action on name.
func (s *SecretStore) Can(principal, name, action string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[name]
	if !ok {
		return false
	}
	for _, allowed := range rec.Permissions[principal] {
		if allowed == action {
			return true
		}
	}
	return false
}

func (s *SecretStore) List() []SecretMetadata {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SecretMetadata, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, SecretMetadata{
			Name:        rec.Name,
			Permissions: copyPermissions(rec.Permissions),
			CreatedAt:   rec.CreatedAt,
			UpdatedAt:   rec.UpdatedAt,
			UpdatedBy:   rec.UpdatedBy,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Put creates or updates a secret. The caller's authorization is checked by
// the HTTP layer before calling, but Put also enforces per-secret update
// permission for existing entries and admin capability for creation or ACL
// changes as defense in depth.
func (s *SecretStore) Put(principal string, admin bool, name, value string, permissions map[string][]string) (bool, error) {
	if !ValidSecretName(name) {
		return false, fmt.Errorf("%w: invalid secret name", ErrInvalid)
	}
	if len(value) > 64*1024 {
		return false, fmt.Errorf("%w: secret value is too large", ErrInvalid)
	}
	perms, err := normalizePermissions(permissions)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, exists := s.records[name]
	now := time.Now().Unix()
	if exists {
		if !hasAction(rec.Permissions[principal], PermUpdate) {
			return false, ErrDenied
		}
		if perms != nil {
			if !admin {
				return false, ErrDenied
			}
			rec.Permissions = perms
		}
		rec.Value = value
		rec.UpdatedAt = now
		rec.UpdatedBy = principal
		s.records[name] = rec
		if err := s.saveLocked(); err != nil {
			return false, err
		}
		return false, nil
	}
	if !admin {
		return false, ErrDenied
	}
	if perms == nil {
		perms = map[string][]string{
			principal: {PermRead, PermUpdate, PermDelete},
		}
	}
	rec = SecretRecord{
		Name:        name,
		Value:       value,
		Permissions: perms,
		CreatedAt:   now,
		UpdatedAt:   now,
		UpdatedBy:   principal,
	}
	s.records[name] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.records, name)
		return false, err
	}
	return true, nil
}

func hasAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func (s *SecretStore) Get(principal, name string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[name]
	if !ok {
		return "", ErrNotFound
	}
	if !hasAction(rec.Permissions[principal], PermRead) {
		return "", ErrDenied
	}
	return rec.Value, nil
}

func (s *SecretStore) Delete(principal, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[name]
	if !ok {
		return ErrNotFound
	}
	if !hasAction(rec.Permissions[principal], PermDelete) {
		return ErrDenied
	}
	delete(s.records, name)
	if err := s.saveLocked(); err != nil {
		s.records[name] = rec
		return err
	}
	return nil
}

// ValuesForInjection resolves manifest secret references to env values
// without exposing them to any API caller.
func (s *SecretStore) ValuesForInjection(refs []SecretRef) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(refs))
	for _, ref := range refs {
		rec, ok := s.records[ref.Name]
		if !ok {
			return nil, fmt.Errorf("secret %s is not defined", ref.Name)
		}
		out[ref.Env] = rec.Value
	}
	return out, nil
}

// CheckRefs verifies that every manifest secret reference exists.
func (s *SecretStore) CheckRefs(refs []SecretRef) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ref := range refs {
		if _, ok := s.records[ref.Name]; !ok {
			return fmt.Errorf("secret %s is not defined", ref.Name)
		}
	}
	return nil
}

// AllValues returns every stored secret value so job logs and audit entries
// can be scrubbed before they are written. Longest values are returned first
// so a secret that contains another secret is still fully redacted.
func (s *SecretStore) AllValues() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]bool)
	values := make([]string, 0, len(s.records))
	for _, rec := range s.records {
		if rec.Value == "" || seen[rec.Value] {
			continue
		}
		seen[rec.Value] = true
		values = append(values, rec.Value)
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return strings.Compare(values[i], values[j]) < 0
	})
	return values
}

// SecretValueForTestExists is intentionally not provided; tests inspect the
// encrypted file directly to prove plaintext is absent.
