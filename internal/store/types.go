package store

type User struct {
	ID                 string
	Username           string
	PasswordHash       string
	Role               string
	Status             string
	MustChangePassword bool
	DefaultRoot        string
	CreatedAt          int64
	LastLoginAt        int64
}

type Service struct {
	ID                string
	Name              string
	Image             string
	Port              int
	IdleTimeoutSecond int
	Enabled           bool
	CreatedAt         int64
}

type Instance struct {
	ID                 string
	UserID             string
	ServiceID          string
	ContainerName      string
	VolumeName         string
	NetworkName        string
	BackendPasswordEnc string
	State              string
	LastActivityAt     int64
	// StoppedAt is when the instance entered the stopped state; zero while
	// the instance is not stopped. Stopped-container retention uses it to
	// measure how long the container has been stopped.
	StoppedAt int64
	CreatedAt int64
	UpdatedAt int64
}

type Session struct {
	ID         string
	UserID     string
	TokenHash  string
	CSRFToken  string
	CreatedAt  int64
	ExpiresAt  int64
	LastSeenAt int64
	User       User

	// ViewAsUserID and ViewAsService record that an admin session is
	// viewing another user's containers; ViewAsService pins the root
	// service that was opened. ViewAsUser is resolved per request by the
	// server and is never stored.
	ViewAsUserID  string
	ViewAsService string
	ViewAsUser    *User

	// RoleNames, Permissions and PermissionsResolved are resolved by the
	// server on every request so a role edit takes effect immediately. They
	// are never stored. A false PermissionsResolved means resolution failed;
	// callers must then deny everything rather than fall back to a role.
	RoleNames           []string
	Permissions         map[string]bool
	PermissionsResolved bool

	// AuthViaToken marks a request authenticated by an API token rather
	// than the browser session cookie. Such requests have no CSRF token and
	// skip CSRF checks; the permission set is still the issuing user's.
	AuthViaToken bool

	// AuthViaBasic marks a proxy request authenticated with HTTP Basic using
	// an API token as the password (username = user, optional @service suffix).
	// It is resolved per request and never stored; the injected control panel
	// is suppressed on this route so mobile/desktop app screens stay intact.
	AuthViaBasic bool
}

// APIToken is one long-lived credential issued from the settings page for
// CLI or automation use. Only the token hash is stored; the plaintext value
// is returned once at issuance. RevokedAt/ExpiresAt are zero while the token
// is active; an expired or revoked row is never accepted.
type APIToken struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	Name       string `json:"name"`
	TokenHash  string `json:"-"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	// CreatedBy records the account that issued the token and
	// CreatedByAdmin marks an administrator issuing it for another user,
	// mirroring secret registration provenance.
	CreatedBy      string `json:"created_by,omitempty"`
	CreatedByAdmin bool   `json:"created_by_admin,omitempty"`
}

type SetupToken struct {
	ID        string
	UserID    string
	TokenHash string
	ExpiresAt int64
	UsedAt    int64
	Username  string
}

// AuditLog records one administrative action. Target holds an ID for user and
// instance actions and free text (a username, service or path) otherwise;
// TargetName snapshots the human-readable label so the entry stays readable
// after the target is gone. ActorName is filled by ListAudit from the users
// table and is not stored.
type AuditLog struct {
	ID         string
	UserID     string
	ActorName  string
	Action     string
	Target     string
	TargetName string
	Detail     string
	CreatedAt  int64
}

// AccessLog records a request that reached or attempted to reach a service
// through the gateway (proxy, Basic auth, secret proxy, transfer reads, or a
// WebSocket/SSE stream start). It is kept separately from AuditLog so
// high-volume traffic never displaces state-change history.
type AccessLog struct {
	ID         string
	UserID     string
	ActorName  string
	Action     string
	Target     string
	TargetName string
	Detail     string
	CreatedAt  int64
}

// DeployRequest is an agent/member deployment application waiting for an
// administrator's approval. RequesterName and DecidedByName are joined for
// display and are not stored columns.
type DeployRequest struct {
	ID            string `json:"id"`
	RequesterID   string `json:"requester_id"`
	RequesterName string `json:"requester_name,omitempty"`
	Service       string `json:"service"`
	Branch        string `json:"branch"`
	Reason        string `json:"reason,omitempty"`
	Status        string `json:"status"`
	JobID         string `json:"job_id,omitempty"`
	DecidedBy     string `json:"decided_by,omitempty"`
	DecidedByName string `json:"decided_by_name,omitempty"`
	DecidedAt     int64  `json:"decided_at,omitempty"`
	CreatedAt     int64  `json:"created_at"`
}

// WebAuthnCredential is one registered passkey. CredentialID and PublicKey are
// stored as raw bytes; Transports is the authenticator's transport list.
type WebAuthnCredential struct {
	ID              string
	UserID          string
	CredentialID    []byte
	PublicKey       []byte
	AttestationType string
	Transports      []string
	Flags           uint32
	SignCount       uint32
	DisplayName     string
	CreatedAt       int64
	LastUsedAt      int64
}

// WebAuthnCeremony is one in-flight WebAuthn begin/finish exchange. TokenHash
// is the hash of the random token carried in an HttpOnly cookie; SessionData is
// the library's serialized ceremony state. Kind is "register" or "login".
type WebAuthnCeremony struct {
	TokenHash   string
	UserID      string
	Kind        string
	SessionData []byte
	CreatedAt   int64
	ExpiresAt   int64
}

// UserSecret is one secret registered for a user by the niwac secret proxy.
// ValueEnc is AES-256-GCM ciphertext under the gateway master key; it is only
// read internally to inject a header and must never be returned by a UI or API.
// RegisteredByAdmin records that somebody other than the target user
// registered (or last overwrote) the entry.
type UserSecret struct {
	ID                string
	UserID            string
	Name              string
	Kind              string
	ValueEnc          string `json:"-"`
	RegisteredBy      string
	RegisteredByAdmin bool
	Disabled          bool
	CreatedAt         int64
	UpdatedAt         int64
}

// UserEnvVar is one non-secret initial environment variable for a user. It is
// injected into every instance of that user at container start.
type UserEnvVar struct {
	UserID    string
	Key       string
	Value     string
	UpdatedBy string
	UpdatedAt int64
}

// UserLLMKey is the per-user gateway credential Niwari minted for a user.
// SecretEnc holds the API key encrypted with the gateway master key.
type UserLLMKey struct {
	UserID       string
	RemoteUserID string
	RemoteKeyID  string
	SecretEnc    string
	KeyPrefix    string
	BudgetID     string
	BudgetUSD    float64
	BudgetReset  string
	// AllowedModels is the comma-joined model allow-list Niwari last applied
	// to the remote user and key; empty means none was applied.
	AllowedModels string
	// Scopes is the comma-joined scope set Niwari last applied to the key.
	Scopes    string
	State     string
	CreatedAt int64
	RotatedAt int64
}

// Role is a named permission set. Builtin roles back the legacy admin/member
// column and cannot be deleted; the admin one is immutable and always carries
// the wildcard permission. Permissions are stored normalized in catalog order.
type Role struct {
	ID          string
	Name        string
	Description string
	Builtin     bool
	Permissions []string
	CreatedAt   int64
	UpdatedAt   int64
}

// RoleAssignment links a user to an additional role. The default role of a
// user is not stored here: it stays in users.role so existing accounts keep
// their exact meaning.
type RoleAssignment struct {
	UserID    string
	RoleID    string
	CreatedAt int64
}

// PermissionOverride is one per-user allow or deny. Effect is "allow" or
// "deny"; deny wins over every role and allow.
type PermissionOverride struct {
	UserID     string
	Permission string
	Effect     string
	CreatedAt  int64
}

type InstanceView struct {
	Instance
	Username string
	Service  string
}
