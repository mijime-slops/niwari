package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

// This file is the single authorization point of the gateway. Handlers never
// compare role strings or inspect users.role; they ask for a permission. The
// effective set is recomputed from the database on every request, so a role
// edit or an override applies to the next request without a restart.

var (
	// errSelfLockout refuses a change that would remove the actor's own
	// role.manage permission. Locking yourself out is never what you meant.
	errSelfLockout = errors.New("change would remove the actor's own role management")
	// errLastManager refuses a change that would leave no enabled account
	// able to manage roles and users.
	errLastManager = errors.New("change would leave no role manager")
)

// userAccess is one user's resolved authorization state.
type userAccess struct {
	Permissions perms.Set
	Inherited   perms.Set // role-derived permissions before user overrides
	RoleNames   []string
}

// accessModel is an in-memory snapshot of every role, assignment and override.
// Mutating endpoints clone it, apply the requested change, and run the
// last-manager guard against the clone before writing anything.
type accessModel struct {
	roles       map[string]store.Role
	byName      map[string]store.Role
	assignments map[string]map[string]bool
	overrides   map[string]map[string]string
	// defaultRole overrides users.role for a proposed change. Users absent
	// from the map keep the role stored on their row.
	defaultRole map[string]string
}

func (s *Server) loadAccessModel(ctx context.Context) (*accessModel, error) {
	roles, err := s.store.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	assignments, err := s.store.ListRoleAssignments(ctx)
	if err != nil {
		return nil, fmt.Errorf("list role assignments: %w", err)
	}
	overrides, err := s.store.ListPermissionOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("list permission overrides: %w", err)
	}
	model := &accessModel{
		roles:       make(map[string]store.Role, len(roles)),
		byName:      make(map[string]store.Role, len(roles)),
		assignments: make(map[string]map[string]bool),
		overrides:   make(map[string]map[string]string),
		defaultRole: make(map[string]string),
	}
	for _, role := range roles {
		model.roles[role.ID] = role
		model.byName[strings.ToLower(role.Name)] = role
	}
	for _, assignment := range assignments {
		if model.assignments[assignment.UserID] == nil {
			model.assignments[assignment.UserID] = make(map[string]bool)
		}
		model.assignments[assignment.UserID][assignment.RoleID] = true
	}
	for _, override := range overrides {
		if model.overrides[override.UserID] == nil {
			model.overrides[override.UserID] = make(map[string]string)
		}
		model.overrides[override.UserID][override.Permission] = override.Effect
	}
	return model, nil
}

func (m *accessModel) clone() *accessModel {
	out := &accessModel{
		roles:       make(map[string]store.Role, len(m.roles)),
		byName:      make(map[string]store.Role, len(m.byName)),
		assignments: make(map[string]map[string]bool, len(m.assignments)),
		overrides:   make(map[string]map[string]string, len(m.overrides)),
		defaultRole: make(map[string]string, len(m.defaultRole)),
	}
	for id, role := range m.roles {
		out.roles[id] = role
	}
	for name, role := range m.byName {
		out.byName[name] = role
	}
	for userID, set := range m.assignments {
		copied := make(map[string]bool, len(set))
		for id := range set {
			copied[id] = true
		}
		out.assignments[userID] = copied
	}
	for userID, set := range m.overrides {
		copied := make(map[string]string, len(set))
		for permission, effect := range set {
			copied[permission] = effect
		}
		out.overrides[userID] = copied
	}
	for userID, role := range m.defaultRole {
		out.defaultRole[userID] = role
	}
	return out
}

// accessFor resolves one user. Role names include the default role first, so
// service definitions that still list roles ("admin", "member", or a custom
// role name) keep working and can use custom roles as well.
func (m *accessModel) accessFor(user store.User) userAccess {
	defaultName := user.Role
	if proposed, ok := m.defaultRole[user.ID]; ok && proposed != "" {
		defaultName = proposed
	}
	roleNames := make([]string, 0, 2+len(m.assignments[user.ID]))
	roles := make([]perms.Role, 0, 1+len(m.assignments[user.ID]))
	if role, ok := m.byName[strings.ToLower(defaultName)]; ok {
		roles = append(roles, perms.Role{Name: role.Name, Permissions: role.Permissions})
		roleNames = append(roleNames, role.Name)
	} else {
		// A database from before role seeding (or a manual edit) still keeps
		// the legacy name visible for service gating.
		roleNames = append(roleNames, defaultName)
	}
	assigned := make([]string, 0, len(m.assignments[user.ID]))
	for roleID := range m.assignments[user.ID] {
		assigned = append(assigned, roleID)
	}
	sort.Strings(assigned)
	for _, roleID := range assigned {
		role, ok := m.roles[roleID]
		if !ok {
			continue
		}
		roles = append(roles, perms.Role{Name: role.Name, Permissions: role.Permissions})
		roleNames = append(roleNames, role.Name)
	}
	roleNames = dedupeStrings(roleNames)

	allows := make([]string, 0)
	denies := make([]string, 0)
	for permission, effect := range m.overrides[user.ID] {
		switch effect {
		case "allow":
			allows = append(allows, permission)
		case "deny":
			denies = append(denies, permission)
		}
	}
	sort.Strings(allows)
	sort.Strings(denies)
	return userAccess{
		Permissions: perms.Resolve(roles, allows, denies),
		Inherited:   perms.Resolve(roles, nil, nil),
		RoleNames:   roleNames,
	}
}

// setDefaultRole proposes a default role change without writing it.
func (m *accessModel) setDefaultRole(userID, role string) {
	m.defaultRole[userID] = role
}

// setAssignments replaces a user's additional role assignments in the model.
func (m *accessModel) setAssignments(userID string, roleIDs []string) {
	set := make(map[string]bool, len(roleIDs))
	for _, id := range roleIDs {
		set[id] = true
	}
	m.assignments[userID] = set
}

// setOverrides replaces a user's per-user overrides in the model.
func (m *accessModel) setOverrides(userID string, overrides map[string]string) {
	copied := make(map[string]string, len(overrides))
	for permission, effect := range overrides {
		copied[permission] = effect
	}
	m.overrides[userID] = copied
}

// overrideRoles replaces a role row in the model, keeping byName consistent
// when the role is renamed.
func (m *accessModel) overrideRole(role store.Role) {
	if old, ok := m.roles[role.ID]; ok {
		delete(m.byName, strings.ToLower(old.Name))
	}
	m.roles[role.ID] = role
	m.byName[strings.ToLower(role.Name)] = role
}

// removeRole takes a role and all of its assignments out of the model.
func (m *accessModel) removeRole(role store.Role) {
	delete(m.roles, role.ID)
	delete(m.byName, strings.ToLower(role.Name))
	for userID, set := range m.assignments {
		delete(set, role.ID)
		m.assignments[userID] = set
	}
}

// dedupeStrings returns unique, sorted values.
func dedupeStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// resolveAccess refreshes the transient permission fields of a session. It
// runs once per request in currentSession. A resolution failure leaves the
// session with an empty set, which denies everything rather than falling back
// to a role name.
func (s *Server) resolveAccess(ctx context.Context, session *store.Session) {
	model, err := s.loadAccessModel(ctx)
	if err != nil {
		s.log.Error("resolve permissions failed", "user", session.UserID, "error", err)
		session.RoleNames = []string{session.User.Role}
		session.Permissions = map[string]bool{}
		session.PermissionsResolved = false
		return
	}
	access := model.accessFor(session.User)
	session.RoleNames = access.RoleNames
	session.Permissions = access.Permissions
	session.PermissionsResolved = true
}

// sessionCan is the server-side permission check used by every handler.
func sessionCan(session *store.Session, permission string) bool {
	if session == nil || !session.PermissionsResolved {
		return false
	}
	return session.Permissions[permission]
}

func sessionCanAny(session *store.Session, permissions ...string) bool {
	for _, permission := range permissions {
		if sessionCan(session, permission) {
			return true
		}
	}
	return false
}

// sessionCanAdminArea reports whether the session has any administrative
// capability, including secret approvals and deploy management. It drives
// the admin navigation link and the control-panel shortcut; regular members
// (whose default role only includes deploy.request) never match it.
func sessionCanAdminArea(session *store.Session) bool {
	return sessionCanAny(session,
		perms.UserRead, perms.UserManage, perms.RoleManage, perms.LogsView,
		perms.SecretAdmin, perms.DeployApprove, perms.DeployExecute, perms.DeployRollback,
	)
}

// requirePagePermission gates a page with an HTML error page on denial.
func (s *Server) requirePagePermission(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAnyPagePermission([]string{permission}, next)
}

// requireAnyPagePermission gates a page on any one of the permissions.
func (s *Server) requireAnyPagePermission(permissions []string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !sessionCanAny(session, permissions...) {
			s.warnPermissionDenied(r, session, "permissions", permissions)
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.permission_denied")
			s.render(w, r, http.StatusForbidden, "error.html", data)
			return
		}
		next(w, r)
	})
}

// requirePermissionCSRF gates an admin form POST: the permission is checked
// before the CSRF token, and both failures render the gateway's error page.
// Token-authenticated API clients and JSON callers receive JSON errors instead.
func (s *Server) requirePermissionCSRF(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAnyPermissionCSRF([]string{permission}, next)
}

// requireAnyPermissionCSRF gates a form POST on any one permission, checking
// the permission before the CSRF token like requirePermissionCSRF.
func (s *Server) requireAnyPermissionCSRF(permissions []string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !sessionCanAny(session, permissions...) {
			s.warnPermissionDenied(r, session, "permissions", permissions)
			if wantsJSONError(r, session) {
				writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
				return
			}
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.permission_denied")
			s.render(w, r, http.StatusForbidden, "error.html", data)
			return
		}
		if !s.csrfOK(r, session) {
			s.log.Warn("csrf validation failed", "user", session.User.Username, "user_id", session.UserID, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r), "has_csrf", r.FormValue("csrf") != "")
			_ = s.audit(r.Context(), session.UserID, "csrf_reject", r.URL.Path, "", "")
			if wantsJSONError(r, session) {
				writeJSONError(w, http.StatusForbidden, s.tr(r, "error.csrf_invalid"))
				return
			}
			data := s.viewDataFor(r, session)
			data.Error = s.tr(r, "error.csrf_invalid")
			s.render(w, r, http.StatusForbidden, "error.html", data)
			return
		}
		next(w, r)
	})
}

// requireAPIPermission gates a JSON endpoint. It answers 403 JSON so fetch/XHR
// clients (shell, transfer) get a machine-readable refusal.
func (s *Server) requireAPIPermission(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAnyAPIPermission([]string{permission}, next)
}

// requireAPICSRF guards a JSON API mutation from cookie-authenticated browser
// sessions while allowing Bearer token clients (whose header is not ambient in
// a browser) to skip the check. Failure is always a JSON 403.
func (s *Server) requireAPICSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !s.csrfOK(r, session) {
			s.rejectAPICSRF(w, r, session)
			return
		}
		next(w, r)
	}
}

// rejectAPICSRF logs and audits a failed JSON/API CSRF check.
func (s *Server) rejectAPICSRF(w http.ResponseWriter, r *http.Request, session *store.Session) {
	s.log.Warn("csrf validation failed", "user", session.User.Username, "user_id", session.UserID, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r), "has_csrf", r.Header.Get("X-CSRF-Token") != "")
	_ = s.audit(r.Context(), session.UserID, "csrf_reject", r.URL.Path, "", "")
	writeJSONError(w, http.StatusForbidden, s.tr(r, "error.csrf_invalid"))
}

func (s *Server) warnPermissionDenied(r *http.Request, session *store.Session, attr string, value any) {
	s.log.Warn("permission denied", "user", session.User.Username, "user_id", session.UserID, attr, value, "method", r.Method, "path", r.URL.Path, "remote", s.clientIP(r))
}

func (s *Server) rejectAPIPermission(w http.ResponseWriter, r *http.Request, session *store.Session, attr string, value any) {
	s.warnPermissionDenied(r, session, attr, value)
	writeJSONError(w, http.StatusForbidden, s.tr(r, "error.permission_denied"))
}

// requireAnyAPIPermission accepts if any one permission is present.
func (s *Server) requireAnyAPIPermission(permissions []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := sessionFrom(r)
		if !sessionCanAny(session, permissions...) {
			s.rejectAPIPermission(w, r, session, "permissions", permissions)
			return
		}
		next(w, r)
	}
}

// ensureManagersRemain is the guard shared by every permission mutation. The
// model is the proposed post-change state; excluded marks accounts that the
// change disables or deletes. It refuses when the change would leave no
// enabled role manager, and when an actor who could manage roles before the
// change would lose that ability. An actor who never had role.manage (for
// example a role holding only user.manage) is not blocked from ordinary user
// administration as long as another manager remains.
func (s *Server) ensureManagersRemain(ctx context.Context, actor store.User, model *accessModel, excluded map[string]bool) error {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	anyManager := false
	for _, user := range users {
		if excluded[user.ID] || user.Status == auth.StatusDisabled {
			continue
		}
		if model.accessFor(user).Permissions.Has(perms.RoleManage) {
			anyManager = true
			break
		}
	}
	if !anyManager {
		return errLastManager
	}
	current, err := s.loadAccessModel(ctx)
	if err != nil {
		return err
	}
	if current.accessFor(actor).Permissions.Has(perms.RoleManage) && !model.accessFor(actor).Permissions.Has(perms.RoleManage) {
		return errSelfLockout
	}
	return nil
}

// permissionChangeDetail renders the audit detail for a permission change:
// the resulting roles, the per-user overrides, and the permissions the change
// added or removed.
func permissionChangeDetail(before, after userAccess, overrides map[string]string) string {
	parts := []string{"roles=" + strings.Join(after.RoleNames, ",")}
	if added, removed := perms.Diff(before.Permissions, after.Permissions); len(added) > 0 || len(removed) > 0 {
		if len(added) > 0 {
			parts = append(parts, "added="+strings.Join(added, ","))
		}
		if len(removed) > 0 {
			parts = append(parts, "removed="+strings.Join(removed, ","))
		}
	}
	allow, deny := make([]string, 0), make([]string, 0)
	for permission, effect := range overrides {
		switch effect {
		case "allow":
			allow = append(allow, permission)
		case "deny":
			deny = append(deny, permission)
		}
	}
	sort.Strings(allow)
	sort.Strings(deny)
	if len(allow) > 0 {
		parts = append(parts, "allow="+strings.Join(allow, ","))
	}
	if len(deny) > 0 {
		parts = append(parts, "deny="+strings.Join(deny, ","))
	}
	return strings.Join(parts, "; ")
}

// rolePermissionDiff renders the audit detail for a role edit.
func rolePermissionDiff(before, after []string) string {
	beforeSet := perms.Resolve([]perms.Role{{Name: "role", Permissions: before}}, nil, nil)
	afterSet := perms.Resolve([]perms.Role{{Name: "role", Permissions: after}}, nil, nil)
	added, removed := perms.Diff(beforeSet, afterSet)
	switch {
	case len(added) == 0 && len(removed) == 0:
		return "permissions unchanged"
	case len(removed) == 0:
		return "added=" + strings.Join(added, ",")
	case len(added) == 0:
		return "removed=" + strings.Join(removed, ",")
	default:
		return "added=" + strings.Join(added, ",") + "; removed=" + strings.Join(removed, ",")
	}
}

// ---------- Template helpers ----------

type permissionItem struct {
	ID         string
	Label      string
	Checked    bool
	Effective  bool
	Inherited  bool
	Override   string
	Tooltip    string
	ClearLabel string
}

type permissionGroup struct {
	Key      string
	Label    string
	Items    []permissionItem
	Selected int
	Total    int
}

// permissionEditor backs both the role and user permission screens so they
// render the same chips, groups and search behavior. Mode is "role" or "user".
type permissionEditor struct {
	Mode             string
	Groups           []permissionGroup
	Disabled         bool
	Count            int
	SearchLabel      string
	DisabledTooltip  string
	InheritLabel     string
	RoleOnTip        string
	RoleOffTip       string
	AllowInheritTip  string
	DenyInheritTip   string
	AllowOverrideTip string
	DenyOverrideTip  string
}

// roleSummary is one row of the role list: the stored role plus the counts the
// page shows so a role's reach is visible at a glance.
type roleSummary struct {
	store.Role
	PermissionCount int
	MemberCount     int
}

// permissionEditorFor builds the grouped chip editor used by role create and
// edit pages.
func permissionEditorFor(lang string, selected []string) *permissionEditor {
	chosen := make(map[string]bool, len(selected))
	for _, id := range selected {
		chosen[id] = true
	}
	all := chosen[perms.All]
	editor := &permissionEditor{
		Mode:            "role",
		Groups:          make([]permissionGroup, 0, len(perms.Groups)),
		SearchLabel:     translate(lang, "perm.search"),
		DisabledTooltip: translate(lang, "perm.tip.disabled"),
		RoleOnTip:       translate(lang, "perm.tip.role_on"),
		RoleOffTip:      translate(lang, "perm.tip.role_off"),
	}
	for _, group := range perms.Groups {
		entry := permissionGroup{Key: group, Label: translate(lang, "perm.group."+group)}
		for _, id := range perms.IDsByGroup(group) {
			checked := all || chosen[id]
			tip := editor.RoleOffTip
			if checked {
				tip = editor.RoleOnTip
			}
			entry.Items = append(entry.Items, permissionItem{
				ID: id, Label: translate(lang, "perm."+id), Checked: checked,
				Effective: checked, Inherited: true, Tooltip: tip,
			})
			entry.Total++
			if checked {
				entry.Selected++
				editor.Count++
			}
		}
		editor.Groups = append(editor.Groups, entry)
	}
	return editor
}

// permissionStatusEditorFor builds the same grouped chip editor for one user's
// effective permissions. Effective is the resolved outcome, Inherited is the
// role-only outcome used when an override is cleared, and Override is the
// explicit per-user effect ("", "allow" or "deny").
func permissionStatusEditorFor(lang string, access userAccess, overrides map[string]string) *permissionEditor {
	editor := &permissionEditor{
		Mode:             "user",
		Groups:           make([]permissionGroup, 0, len(perms.Groups)),
		SearchLabel:      translate(lang, "perm.search"),
		DisabledTooltip:  translate(lang, "perm.tip.disabled"),
		InheritLabel:     translate(lang, "perm.inherit"),
		AllowInheritTip:  translate(lang, "perm.tip.allow_inherit"),
		DenyInheritTip:   translate(lang, "perm.tip.deny_inherit"),
		AllowOverrideTip: translate(lang, "perm.tip.allow_override"),
		DenyOverrideTip:  translate(lang, "perm.tip.deny_override"),
	}
	for _, group := range perms.Groups {
		entry := permissionGroup{Key: group, Label: translate(lang, "perm.group."+group)}
		for _, id := range perms.IDsByGroup(group) {
			effect := overrides[id]
			if effect != "allow" && effect != "deny" {
				effect = ""
			}
			effective := access.Permissions[id]
			label := translate(lang, "perm."+id)
			tip := editor.DenyInheritTip
			switch {
			case effect == "allow":
				tip = editor.AllowOverrideTip
			case effect == "deny":
				tip = editor.DenyOverrideTip
			case effective:
				tip = editor.AllowInheritTip
			}
			entry.Items = append(entry.Items, permissionItem{
				ID: id, Label: label, Checked: effective,
				Effective: effective, Inherited: access.Inherited[id], Override: effect,
				Tooltip: tip, ClearLabel: translate(lang, "admin.user.permissions.remove_override", label),
			})
			entry.Total++
			if effective {
				entry.Selected++
				editor.Count++
			}
		}
		editor.Groups = append(editor.Groups, entry)
	}
	return editor
}
