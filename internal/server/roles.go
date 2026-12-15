package server

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

// roleNamePattern keeps role names suitable for services.toml's roles list and
// for rendering without escaping surprises.
var roleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)

// roleGuardKey maps the shared permission-mutation guards to translated
// messages.
func roleGuardKey(err error) string {
	switch {
	case errors.Is(err, errSelfLockout):
		return "admin.error.self_lockout"
	case errors.Is(err, errLastManager):
		return "admin.error.last_manager"
	default:
		return "admin.error.permission_update"
	}
}

func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = roleFlash(r)
	data.Roles = s.roleSummaries(r.Context())
	s.render(w, r, http.StatusOK, "admin_roles.html", data)
}

func (s *Server) handleRoleNew(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.RoleEditor = permissionEditorFor(languageFrom(r), nil)
	data.RoleNew = true
	s.render(w, r, http.StatusOK, "admin_roles.html", data)
}

func (s *Server) handleRoleCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	description := strings.TrimSpace(r.FormValue("description"))
	if !roleNamePattern.MatchString(name) {
		s.adminError(w, r, "admin.error.invalid_role_name")
		return
	}
	if len(description) > 200 || strings.ContainsAny(description, "\r\n\x00") {
		s.adminError(w, r, "admin.error.invalid_role_description")
		return
	}
	permissions, err := readRolePermissions(r)
	if err != nil {
		s.adminError(w, r, "admin.error.invalid_permission")
		return
	}
	id, err := ids.New("rol")
	if err != nil {
		s.adminError(w, r, "admin.error.create_role")
		return
	}
	role, err := s.store.CreateRole(r.Context(), store.Role{ID: id, Name: name, Description: description, Permissions: permissions})
	if errors.Is(err, store.ErrConflict) {
		s.adminError(w, r, "admin.error.role_exists")
		return
	}
	if err != nil {
		s.adminError(w, r, "admin.error.create_role")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "role_create", role.ID, role.Name, "permissions="+strings.Join(role.Permissions, ","))
	s.renderRoleEdit(w, r, role.ID, "admin.flash.role_created")
}

func (s *Server) handleRoleEdit(w http.ResponseWriter, r *http.Request) {
	role, err := s.store.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.role_not_found")
		return
	}
	s.renderRoleEdit(w, r, role.ID, roleFlash(r))
}

func (s *Server) handleRoleUpdate(w http.ResponseWriter, r *http.Request) {
	role, err := s.store.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.role_not_found")
		return
	}
	// The built-in admin role always carries every permission. Editing it
	// cannot improve access and could lock the deployment out, so it is
	// immutable; the member default is editable because it cannot manage.
	if role.Builtin && strings.EqualFold(role.Name, "admin") {
		s.adminError(w, r, "admin.error.role_immutable")
		return
	}
	name := role.Name
	description := role.Description
	if !role.Builtin {
		name = strings.TrimSpace(r.FormValue("name"))
		description = strings.TrimSpace(r.FormValue("description"))
		if !roleNamePattern.MatchString(name) {
			s.adminError(w, r, "admin.error.invalid_role_name")
			return
		}
		if len(description) > 200 || strings.ContainsAny(description, "\r\n\x00") {
			s.adminError(w, r, "admin.error.invalid_role_description")
			return
		}
	}
	permissions, err := readRolePermissions(r)
	if err != nil {
		s.adminError(w, r, "admin.error.invalid_permission")
		return
	}
	proposed := role
	proposed.Name = name
	proposed.Description = description
	proposed.Permissions = permissions

	// Refuse an edit that would remove the last role manager or the actor's
	// own ability to manage roles.
	model, err := s.loadAccessModel(r.Context())
	if err != nil {
		s.adminError(w, r, "admin.error.permission_update")
		return
	}
	proposedModel := model.clone()
	proposedModel.overrideRole(proposed)
	if err := s.ensureManagersRemain(r.Context(), sessionFrom(r).User, proposedModel, nil); err != nil {
		s.adminError(w, r, roleGuardKey(err))
		return
	}
	updated, err := s.store.UpdateRole(r.Context(), proposed)
	if errors.Is(err, store.ErrConflict) {
		s.adminError(w, r, "admin.error.role_exists")
		return
	}
	if err != nil {
		s.adminError(w, r, "admin.error.update_role")
		return
	}
	actor := sessionFrom(r)
	detail := rolePermissionDiff(role.Permissions, updated.Permissions)
	if role.Name != updated.Name {
		detail = "name=" + role.Name + "->" + updated.Name + "; " + detail
	}
	_ = s.audit(r.Context(), actor.UserID, "role_update", updated.ID, updated.Name, detail)
	s.resolveAccess(r.Context(), actor)
	s.renderRoleEdit(w, r, updated.ID, "admin.flash.role_updated")
}

func (s *Server) handleRoleDelete(w http.ResponseWriter, r *http.Request) {
	role, err := s.store.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.role_not_found")
		return
	}
	if role.Builtin {
		s.adminError(w, r, "admin.error.role_builtin_delete")
		return
	}
	model, err := s.loadAccessModel(r.Context())
	if err != nil {
		s.adminError(w, r, "admin.error.permission_update")
		return
	}
	proposed := model.clone()
	proposed.removeRole(role)
	if err := s.ensureManagersRemain(r.Context(), sessionFrom(r).User, proposed, nil); err != nil {
		s.adminError(w, r, roleGuardKey(err))
		return
	}
	if err := s.store.DeleteRole(r.Context(), role.ID); err != nil {
		if errors.Is(err, store.ErrBuiltinRole) {
			s.adminError(w, r, "admin.error.role_builtin_delete")
			return
		}
		s.adminError(w, r, "admin.error.delete_role")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "role_delete", role.ID, role.Name, "permissions="+strings.Join(role.Permissions, ","))
	s.resolveAccess(r.Context(), actor)
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, "admin.flash.role_deleted")
	data.Roles = s.roleSummaries(r.Context())
	data.RoleEditor = permissionEditorFor(languageFrom(r), nil)
	s.render(w, r, http.StatusOK, "admin_roles.html", data)
}

// handleUserPermissions saves a user's default role, additional roles and
// per-user overrides in one guarded operation.
func (s *Server) handleUserPermissions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actor := sessionFrom(r)
	target, err := s.store.GetUser(ctx, r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	defaultRole := strings.TrimSpace(r.FormValue("default_role"))
	if defaultRole != "admin" && defaultRole != "member" {
		s.adminError(w, r, "admin.error.invalid_role")
		return
	}
	model, err := s.loadAccessModel(ctx)
	if err != nil {
		s.adminError(w, r, "admin.error.permission_update")
		return
	}
	roleIDs, err := s.customRoleIDs(model, r.Form["role"])
	if err != nil {
		s.adminError(w, r, "admin.error.invalid_role")
		return
	}
	overrides, err := readUserOverrides(r)
	if err != nil {
		s.adminError(w, r, "admin.error.invalid_permission")
		return
	}

	before := model.accessFor(target)
	proposed := model.clone()
	proposed.setDefaultRole(target.ID, defaultRole)
	proposed.setAssignments(target.ID, roleIDs)
	proposed.setOverrides(target.ID, overrides)
	after := proposed.accessFor(target)

	if err := s.ensureManagersRemain(ctx, actor.User, proposed, nil); err != nil {
		s.adminError(w, r, roleGuardKey(err))
		return
	}
	if err := s.store.SaveUserAccess(ctx, target.ID, defaultRole, roleIDs, overrides); err != nil {
		s.adminError(w, r, "admin.error.permission_update")
		return
	}
	detail := permissionChangeDetail(before, after, overrides)
	_ = s.audit(ctx, actor.UserID, "user_permissions_update", target.ID, target.Username, detail)

	// The change may have touched the actor (self), so refresh both the
	// stored row and the session's transient permission fields before
	// rendering the page with its capability-dependent sections.
	if refreshed, err := s.store.GetUser(ctx, actor.UserID); err == nil {
		actor.User = refreshed
	}
	s.resolveAccess(ctx, actor)
	updated, err := s.store.GetUser(ctx, target.ID)
	if err != nil {
		s.renderAdmin(w, r, "admin.flash.permissions_updated", "")
		return
	}
	data := s.viewDataFor(r, actor)
	data.Flash = s.tr(r, "admin.flash.permissions_updated")
	s.fillAdminUser(r, &data, &updated)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

// customRoleIDs validates the submitted additional roles: unknown IDs and the
// built-in defaults (which are selected with default_role instead) are
// refused rather than silently ignored.
func (s *Server) customRoleIDs(model *accessModel, values []string) ([]string, error) {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		role, ok := model.roles[value]
		if !ok || role.Builtin {
			return nil, errors.New("invalid role assignment")
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

// readRolePermissions reads the grouped checkbox list. The wildcard is never
// accepted from a form: only the built-in admin role carries it, by code.
func readRolePermissions(r *http.Request) ([]string, error) {
	values := r.Form["perm"]
	for _, value := range values {
		if value == perms.All || !perms.Valid(value) {
			return nil, errors.New("invalid permission")
		}
	}
	return perms.Sort(values), nil
}

// readUserOverrides reads the exception-only override editor. "inherit" or an
// absent field means no override; allow and deny are stored. The add picker
// merges one new exception into the same submission so the page works without
// client-side scripting.
func readUserOverrides(r *http.Request) (map[string]string, error) {
	overrides := make(map[string]string)
	for _, def := range perms.Catalog() {
		switch value := strings.TrimSpace(r.FormValue("override." + def.ID)); value {
		case "", "inherit":
		case "allow", "deny":
			overrides[def.ID] = value
		default:
			return nil, errors.New("invalid override")
		}
	}
	addPermission := strings.TrimSpace(r.FormValue("add_permission"))
	if addPermission != "" {
		if addPermission == perms.All || !perms.Valid(addPermission) {
			return nil, errors.New("invalid override")
		}
		addEffect := strings.TrimSpace(r.FormValue("add_effect"))
		if addEffect != "allow" && addEffect != "deny" {
			return nil, errors.New("invalid override")
		}
		overrides[addPermission] = addEffect
	}
	return overrides, nil
}

// guardUserRemoval refuses a delete or disable that would leave no role
// manager or that would remove the actor's own management rights.
func (s *Server) guardUserRemoval(r *http.Request, actor store.User, target store.User) error {
	model, err := s.loadAccessModel(r.Context())
	if err != nil {
		return err
	}
	return s.ensureManagersRemain(r.Context(), actor, model, map[string]bool{target.ID: true})
}

// renderRoleEdit renders the role detail form and its member list.
func (s *Server) renderRoleEdit(w http.ResponseWriter, r *http.Request, roleID, flashKey string) {
	role, err := s.store.GetRole(r.Context(), roleID)
	if err != nil {
		s.adminError(w, r, "admin.error.role_not_found")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	if flashKey != "" {
		data.Flash = s.tr(r, flashKey)
	}
	data.Role = &role
	data.RoleEditor = permissionEditorFor(languageFrom(r), role.Permissions)
	data.RoleEditor.Disabled = role.Builtin && strings.EqualFold(role.Name, "admin")
	data.RoleMembers = s.roleMemberNames(r, role)
	data.RoleDeletable = !role.Builtin
	data.Roles = s.roleSummaries(r.Context())
	s.render(w, r, http.StatusOK, "admin_roles.html", data)
}

func (s *Server) roleMemberNames(r *http.Request, role store.Role) []string {
	ctx := r.Context()
	users, _ := s.store.ListUsers(ctx)
	names := make([]string, 0)
	if role.Builtin {
		for _, user := range users {
			if strings.EqualFold(user.Role, role.Name) {
				names = append(names, user.Username)
			}
		}
	} else {
		assignments, _ := s.store.ListRoleAssignments(ctx)
		assigned := make(map[string]bool)
		for _, assignment := range assignments {
			if assignment.RoleID == role.ID {
				assigned[assignment.UserID] = true
			}
		}
		for _, user := range users {
			if assigned[user.ID] {
				names = append(names, user.Username)
			}
		}
	}
	sort.Strings(names)
	return names
}

// roleFlash maps the role pages' flash codes to translated messages. Unknown
// codes render nothing rather than echoing user input.
func roleFlash(r *http.Request) string {
	key := ""
	switch r.URL.Query().Get("flash") {
	case "role_created":
		key = "admin.flash.role_created"
	case "role_updated":
		key = "admin.flash.role_updated"
	case "role_deleted":
		key = "admin.flash.role_deleted"
	}
	if key == "" {
		return ""
	}
	return translate(languageFrom(r), key)
}
