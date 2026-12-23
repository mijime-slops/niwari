package server

import (
	"html/template"

	"github.com/mijime-slops/niwari/internal/deploy"
	"github.com/mijime-slops/niwari/internal/store"
)

type serviceLink struct {
	Title     string
	Path      string // entry URL: alias for root services, mount for path services
	IsDefault bool
}

// formOption is one option of the shared select input atom.
type formOption struct {
	Value    string
	Label    string
	Selected bool
}

// budgetView is the per-user spend summary shown on the home page, fed by
// the user's own Otari key through the manager.
type budgetView struct {
	UsedUSD      float64
	LimitUSD     float64
	RemainingUSD float64
	ResetAt      string
}

type viewData struct {
	User            *store.User
	CSRF            template.HTML
	CSRFToken       string
	Flash           string
	Error           string
	Username        string
	Token           string
	Users           []store.User
	Instances       []store.InstanceView
	UserRows        []adminUserRow
	Audit           []auditEntry
	Access          []auditEntry
	SetupURL        string
	Services        []serviceLink
	Budget          *budgetView
	Passkeys        []store.WebAuthnCredential
	PasskeyEnabled  bool
	APITokens       []apiTokenRow
	NewToken        string
	NewTokenName    string
	ViewAs          *store.User
	ViewAsService   string
	Lang            string
	LangNext        string
	CurrentPath     string
	TransferMaxSize int64

	// Admin user detail page. AdminUser is the account the page is about;
	// UserInstances and UserAudit are its own rows.
	AdminUser     *store.User
	UserInstances []store.InstanceView
	UserAudit     []auditEntry

	// Deployment integration. DeployEnabled mirrors whether the deployer
	// client is configured; DeployJob is only set on the admin job page.
	DeployEnabled     bool
	DeployIsAdmin     bool
	DeployServices    []deploy.ServiceInfo
	DeployJobs        []deploy.Job
	DeployRequests    []store.DeployRequest
	DeployRequestJobs map[string]string
	DeployJob         *deploy.Job
	DeployLogs        string
	DeployError       string

	// Authorization. These mirror the session's resolved permission set so
	// templates only decide what to draw; every endpoint checks again.
	CanSecretRead     bool
	CanSecretUpdate   bool
	CanSecretDelete   bool
	CanSecretAdmin    bool
	NavSecrets        bool
	Secrets           []secretRow
	PendingApprovals  []approvalRow
	EnvVars           []store.UserEnvVar
	AdminSecrets      []secretRow
	AdminEnvVars      []store.UserEnvVar
	AdminTokens       []apiTokenRow
	AdminNewToken     string
	AdminNewTokenName string
	// Per-user LLM budget editor on the account detail page. Only shown to
	// user.manage actors when the Otari per-user backend is configured.
	AdminLLMBudgetEnabled      bool
	AdminLLMBudgetSet          bool
	AdminLLMBudgetUSD          float64
	AdminLLMBudgetDefaultUSD   float64
	AdminLLMBudgetEffectiveUSD float64
	AdminLLMBudgetResetLabel   string
	CanUserRead                bool
	CanUserManage              bool
	CanRoleManage              bool
	CanLogsView                bool
	CanTransfer                bool
	CanTransferUpload          bool
	CanTransferDownload        bool
	CanTransferDelete          bool
	CanDeployRequest           bool
	CanDeployApprove           bool
	CanDeployExecute           bool
	CanDeployRollback          bool
	CanInstanceStart           bool
	CanInstanceStop            bool
	CanInstanceDelete          bool
	CanInstanceAccess          bool
	NavAdmin                   bool
	NavDeploy                  bool

	// Role administration. Roles is the list page; Role and RoleEditor are
	// the create/edit form.
	Roles         []roleSummary
	Role          *store.Role
	RoleEditor    *permissionEditor
	RoleMembers   []string
	RoleDeletable bool

	// Per-user permission editor on the account detail page.
	UserDefaultRoles     []string
	UserRoleChoices      []store.Role
	UserRoleIDs          []string
	UserPermissionEditor *permissionEditor
	UserEffectiveCount   int
	RoleNew              bool
}
