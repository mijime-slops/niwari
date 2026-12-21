// Package perms defines Niwari's operation-level permissions and resolves the
// effective permission set of one user.
//
// Niwari decides every authorization question on the server from an explicit
// permission set. A user gets permissions from three places, in this order:
//
//  1. Roles. The user's default role (the admin/member column kept from the
//     original model) and every assigned role contribute their permissions.
//  2. Per-user allows. An explicit allow adds one permission.
//  3. Per-user denies. An explicit deny removes a permission again.
//
// Denies always win, including over a role permission. Anything not present in
// the resolved set is denied. The wildcard "*" only appears in role
// permissions (the built-in admin role); it grants every permission in the
// catalog.
package perms

import "sort"

// All is the wildcard permission the built-in admin role carries. It is not a
// permission a user can select in the UI and is never stored as an override.
const All = "*"

// Permission IDs. These strings are the stable contract used by audit rows,
// role records, overrides and, later, the deploy integration. Adding a
// permission is safe; renaming one changes stored policy and is not.
const (
	DeployRequest  = "deploy.request"
	DeployApprove  = "deploy.approve"
	DeployExecute  = "deploy.execute"
	DeployRollback = "deploy.rollback"

	LogsView = "logs.view"

	TransferList     = "transfer.list"
	TransferUpload   = "transfer.upload"
	TransferDownload = "transfer.download"
	TransferDelete   = "transfer.delete"

	ShellExec = "shell.exec"

	InstanceStart  = "instance.start"
	InstanceStop   = "instance.stop"
	InstanceDelete = "instance.delete"
	InstanceAccess = "instance.access"

	UserRead   = "user.read"
	UserManage = "user.manage"
	RoleManage = "role.manage"

	SecretRead   = "secret.read"
	SecretUpdate = "secret.update"
	SecretDelete = "secret.delete"
	SecretAdmin  = "secret.admin"

	ServiceOpen = "service.open"
)

// Permission groups keep the admin UI and the catalog readable.
const (
	GroupDeploy   = "deploy"
	GroupLogs     = "logs"
	GroupTransfer = "transfer"
	GroupShell    = "shell"
	GroupInstance = "instance"
	GroupUser     = "user"
	GroupRole     = "role"
	GroupSecret   = "secret"
	GroupService  = "service"
)

// Definition is one operation-level permission.
type Definition struct {
	ID    string
	Group string
}

// catalog is ordered: the admin UI and audit diffs render it in this order.
var catalog = []Definition{
	{ID: DeployRequest, Group: GroupDeploy},
	{ID: DeployApprove, Group: GroupDeploy},
	{ID: DeployExecute, Group: GroupDeploy},
	{ID: DeployRollback, Group: GroupDeploy},

	{ID: LogsView, Group: GroupLogs},

	{ID: TransferList, Group: GroupTransfer},
	{ID: TransferUpload, Group: GroupTransfer},
	{ID: TransferDownload, Group: GroupTransfer},
	{ID: TransferDelete, Group: GroupTransfer},

	{ID: ShellExec, Group: GroupShell},

	{ID: InstanceStart, Group: GroupInstance},
	{ID: InstanceStop, Group: GroupInstance},
	{ID: InstanceDelete, Group: GroupInstance},
	{ID: InstanceAccess, Group: GroupInstance},

	{ID: UserRead, Group: GroupUser},
	{ID: UserManage, Group: GroupUser},
	{ID: RoleManage, Group: GroupRole},

	{ID: SecretRead, Group: GroupSecret},
	{ID: SecretUpdate, Group: GroupSecret},
	{ID: SecretDelete, Group: GroupSecret},
	{ID: SecretAdmin, Group: GroupSecret},

	{ID: ServiceOpen, Group: GroupService},
}

// Groups is the display order of the catalog's groups.
var Groups = []string{
	GroupDeploy, GroupLogs, GroupTransfer, GroupShell, GroupInstance,
	GroupUser, GroupRole, GroupSecret, GroupService,
}

var (
	order  = make(map[string]int, len(catalog))
	groups = make(map[string][]string, len(Groups))
)

func init() {
	for i, def := range catalog {
		order[def.ID] = i
		groups[def.Group] = append(groups[def.Group], def.ID)
	}
}

// Catalog returns every permission in display order.
func Catalog() []Definition {
	return append([]Definition(nil), catalog...)
}

// AllIDs returns every permission ID in display order.
func AllIDs() []string {
	ids := make([]string, 0, len(catalog))
	for _, def := range catalog {
		ids = append(ids, def.ID)
	}
	return ids
}

// IDsByGroup returns the permission IDs of one group in display order.
func IDsByGroup(group string) []string {
	return append([]string(nil), groups[group]...)
}

// Valid reports whether id names a permission in the catalog.
func Valid(id string) bool {
	_, ok := order[id]
	return ok
}

// Sort orders permission IDs by the catalog, dropping duplicates and unknown
// IDs. It is how role records and audit details are normalized.
func Sort(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == All || Valid(id) {
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		oi, iok := order[out[i]]
		oj, jok := order[out[j]]
		switch {
		case iok && jok:
			return oi < oj
		case iok:
			return true
		case jok:
			return false
		default:
			return out[i] < out[j]
		}
	})
	return out
}

// Role is the part of a role the resolver needs: a name for display and its
// permissions.
type Role struct {
	Name        string
	Permissions []string
}

// Set is an effective permission set. A missing key means denied.
type Set map[string]bool

// Has reports whether the set contains the permission.
func (s Set) Has(permission string) bool {
	return s[permission]
}

// Resolve computes the effective set. Role permissions and allows are added,
// then denies are removed. Denies win over every grant, and unknown IDs are
// ignored so a stale row can never widen access.
func Resolve(roles []Role, allows, denies []string) Set {
	set := make(Set, len(catalog))
	add := func(list []string) {
		for _, id := range list {
			if id == All {
				for _, def := range catalog {
					set[def.ID] = true
				}
				continue
			}
			if Valid(id) {
				set[id] = true
			}
		}
	}
	for _, role := range roles {
		add(role.Permissions)
	}
	add(allows)
	for _, id := range denies {
		if id == All {
			for _, def := range catalog {
				delete(set, def.ID)
			}
			continue
		}
		delete(set, id)
	}
	return set
}

// Diff returns the permissions added and removed between two sets, in catalog
// order.
func Diff(before, after Set) (added, removed []string) {
	for _, def := range catalog {
		switch {
		case !before[def.ID] && after[def.ID]:
			added = append(added, def.ID)
		case before[def.ID] && !after[def.ID]:
			removed = append(removed, def.ID)
		}
	}
	return added, removed
}

// DefaultMember is the built-in member role: exactly the operations a member
// could perform before roles existed (services, file transfer, shell), plus
// deploy requests, which the deploy integration allows every signed-in user to
// submit.
func DefaultMember() []string {
	return []string{
		DeployRequest,
		TransferList,
		TransferUpload,
		TransferDownload,
		TransferDelete,
		ShellExec,
		ServiceOpen,
	}
}
