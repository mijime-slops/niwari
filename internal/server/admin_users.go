package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/store"
)

// adminUserRow is one account summary row on the admin list page. Instances
// come from the local database; no gateway usage lookup is involved.
type adminUserRow struct {
	User      store.User
	Instances []store.InstanceView
}

// adminUserRows groups the already-loaded instance rows by account while
// preserving the user ordering from ListUsers.
func adminUserRows(users []store.User, instances []store.InstanceView) []adminUserRow {
	byUser := make(map[string][]store.InstanceView, len(users))
	for _, instance := range instances {
		byUser[instance.UserID] = append(byUser[instance.UserID], instance)
	}
	rows := make([]adminUserRow, 0, len(users))
	for _, user := range users {
		rows = append(rows, adminUserRow{User: user, Instances: byUser[user.ID]})
	}
	return rows
}

// roleSummaries pairs every role with its permission and member counts. A
// built-in role's members are the accounts whose default role has that name;
// a custom role's members are its explicit assignments.
func (s *Server) roleSummaries(ctx context.Context) []roleSummary {
	roles, _ := s.store.ListRoles(ctx)
	users, _ := s.store.ListUsers(ctx)
	assignments, _ := s.store.ListRoleAssignments(ctx)
	members := make(map[string]int, len(roles))
	for _, user := range users {
		for _, role := range roles {
			if role.Builtin && strings.EqualFold(role.Name, user.Role) {
				members[role.ID]++
			}
		}
	}
	for _, assignment := range assignments {
		members[assignment.RoleID]++
	}
	summaries := make([]roleSummary, 0, len(roles))
	for _, role := range roles {
		count := len(role.Permissions)
		for _, permission := range role.Permissions {
			if permission == perms.All {
				count = len(perms.AllIDs())
				break
			}
		}
		summaries = append(summaries, roleSummary{Role: role, PermissionCount: count, MemberCount: members[role.ID]})
	}
	return summaries
}

// handleAdminUser renders one account's detail page: its account state,
// instances, permissions, admin actions and audit trail in one place, so the
// list page can stay a lean overview.
func (s *Server) handleAdminUser(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = r.URL.Query().Get("flash")
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

// fillAdminUser loads the detail page's per-account rows. The account and its
// instances need user.read; the permission editor needs role.manage; the audit
// trail needs logs.view.
func (s *Server) fillAdminUser(r *http.Request, data *viewData, user *store.User) {
	ctx := r.Context()
	session := sessionFrom(r)
	data.AdminUser = user
	if sessionCan(session, perms.UserRead) {
		data.UserInstances, _ = s.store.ListInstanceViewsByUser(ctx, user.ID)
	}
	if sessionCan(session, perms.LogsView) {
		users, _ := s.store.ListUsers(ctx)
		logs, _ := s.store.ListAuditByUser(ctx, user.ID, 50)
		data.UserAudit = s.auditEntries(r, logs, users, data.UserInstances)
	}
	if sessionCan(session, perms.RoleManage) {
		s.fillUserPermissionEditor(r, data, user)
	}
	if sessionCan(session, perms.SecretAdmin) {
		secrets, err := s.store.ListUserSecrets(ctx, user.ID)
		if err != nil {
			s.log.Warn("list target secrets failed", "user", user.ID, "error", err)
		} else {
			data.AdminSecrets = s.secretRows(ctx, secrets)
		}
	}
	if sessionCan(session, perms.UserManage) {
		vars, err := s.store.ListUserEnvVars(ctx, user.ID)
		if err != nil {
			s.log.Warn("list target environment failed", "user", user.ID, "error", err)
		} else {
			data.AdminEnvVars = vars
		}
		tokens, err := s.store.ListAPITokensByUser(ctx, user.ID)
		if err != nil {
			s.log.Warn("list target api tokens failed", "user", user.ID, "error", err)
		} else {
			data.AdminTokens = s.tokenRows(ctx, tokens)
		}
		if s.cfg.LLMBackend == "otari" {
			data.AdminLLMBudgetEnabled = true
			data.AdminLLMBudgetDefaultUSD = s.cfg.LLMUserBudgetUSD
			data.AdminLLMBudgetEffectiveUSD = s.cfg.LLMUserBudgetUSD
			data.AdminLLMBudgetResetLabel = s.tr(r, "budget.reset."+s.cfg.LLMUserBudgetReset)
			budget, ok, err := s.store.GetUserLLMBudget(ctx, user.ID)
			if err != nil {
				s.log.Warn("read user LLM budget failed", "user", user.ID, "error", err)
			} else if ok {
				data.AdminLLMBudgetSet = true
				data.AdminLLMBudgetUSD = budget
				data.AdminLLMBudgetEffectiveUSD = budget
			}
		}
	}
}

// fillUserPermissionEditor prepares the per-user default role, role assignment
// and tappable effective-permission chips.
func (s *Server) fillUserPermissionEditor(r *http.Request, data *viewData, user *store.User) {
	ctx := r.Context()
	model, err := s.loadAccessModel(ctx)
	if err != nil {
		s.log.Error("load access model failed", "user", user.ID, "error", err)
		return
	}
	access := model.accessFor(*user)

	assigned := model.assignments[user.ID]
	custom := make([]store.Role, 0, len(model.roles))
	for _, role := range model.roles {
		if role.Builtin {
			continue
		}
		custom = append(custom, role)
	}
	sort.Slice(custom, func(i, j int) bool { return strings.ToLower(custom[i].Name) < strings.ToLower(custom[j].Name) })
	assignedIDs := make([]string, 0, len(assigned))
	for id := range assigned {
		assignedIDs = append(assignedIDs, id)
	}
	sort.Strings(assignedIDs)
	overrides := make(map[string]string, len(model.overrides[user.ID]))
	for permission, effect := range model.overrides[user.ID] {
		overrides[permission] = effect
	}

	data.UserRoleChoices = custom
	data.UserRoleIDs = assignedIDs
	data.UserPermissionEditor = permissionStatusEditorFor(languageFrom(r), access, overrides)
	data.UserEffectiveCount = len(access.Permissions)
}

// targetHoldsPermission reports whether a target account currently holds a
// permission. User administration uses it to stop a user.manage-only actor
// from taking over an account that can manage roles.
func (s *Server) targetHoldsPermission(ctx context.Context, target store.User, permission string) (bool, error) {
	model, err := s.loadAccessModel(ctx)
	if err != nil {
		return false, err
	}
	return model.accessFor(target).Permissions.Has(permission), nil
}

// requireManageRoleTarget refuses user administration aimed at an account
// that holds role.manage unless the actor can manage roles too. Without this,
// user.manage alone could reset an administrator's password or disabled flag.
func (s *Server) requireManageRoleTarget(w http.ResponseWriter, r *http.Request, target store.User) bool {
	session := sessionFrom(r)
	if sessionCan(session, perms.RoleManage) {
		return true
	}
	holds, err := s.targetHoldsPermission(r.Context(), target, perms.RoleManage)
	if err != nil {
		s.adminError(w, r, "admin.error.permission_update")
		return false
	}
	if holds {
		s.permissionDeniedPage(w, r)
		return false
	}
	return true
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	role := r.FormValue("role")
	if err := auth.ValidateUsername(username); err != nil {
		s.adminError(w, r, "admin.error.invalid_username")
		return
	}
	if role != auth.RoleAdmin && role != auth.RoleMember {
		s.adminError(w, r, "admin.error.invalid_role")
		return
	}
	// Creating an administrator is a role-management act: a user.manage-only
	// role must not mint an account that outranks it.
	if role == auth.RoleAdmin && !sessionCan(sessionFrom(r), perms.RoleManage) {
		s.permissionDeniedPage(w, r)
		return
	}
	id, err := ids.New("usr")
	if err != nil {
		s.adminError(w, r, "admin.error.create_user_id")
		return
	}
	user, err := s.store.CreateUser(r.Context(), store.User{ID: id, Username: username, Role: role, Status: auth.StatusInvited, MustChangePassword: true})
	if errors.Is(err, store.ErrConflict) {
		s.adminError(w, r, "admin.error.username_exists")
		return
	}
	if err != nil {
		s.adminError(w, r, "admin.error.create_user")
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "admin.error.create_setup_url")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_create", user.ID, user.Username, "")
	s.renderAdmin(w, r, "admin.flash.user_created", setupURL)
}

func (s *Server) handleUserSetup(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if user.Status == auth.StatusDisabled {
		s.adminError(w, r, "admin.error.disabled_setup")
		return
	}
	if !s.requireManageRoleTarget(w, r, user) {
		return
	}
	setupURL, err := s.newSetupURL(r.Context(), user)
	if err != nil {
		s.adminError(w, r, "admin.error.create_setup_url")
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_setup_url", user.ID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.setup_reissued", setupURL, user.ID)
		return
	}
	s.renderAdmin(w, r, "admin.flash.setup_reissued", setupURL)
}

func (s *Server) newSetupURL(ctx context.Context, user store.User) (string, error) {
	token, err := auth.RandomToken(32)
	if err != nil {
		return "", err
	}
	id, err := ids.New("set")
	if err != nil {
		return "", err
	}
	if err := s.store.CreateSetupToken(ctx, store.SetupToken{ID: id, UserID: user.ID, TokenHash: auth.HashToken(token), ExpiresAt: time.Now().Add(s.cfg.SetupTTL).Unix()}); err != nil {
		return "", err
	}
	return strings.TrimRight(s.cfg.BaseURL, "/") + "/niwari/setup?token=" + url.QueryEscape(token), nil
}

func (s *Server) handleUserDisable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := sessionFrom(r)
	if actor.UserID == userID {
		s.adminError(w, r, "admin.error.self_disable")
		return
	}
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if !s.requireManageRoleTarget(w, r, user) {
		return
	}
	if err := s.guardUserRemoval(r, actor.User, user); err != nil {
		s.adminError(w, r, roleGuardKey(err))
		return
	}
	if err := s.store.DisableUser(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.disable_user")
		return
	}
	s.closeUserConnections(userID)
	instances, _ := s.store.ListInstancesByUser(r.Context(), userID)
	for _, instance := range instances {
		_ = s.manager.StopForced(r.Context(), instance.ID)
	}
	if err := s.manager.DisableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("disable user LLM key failed", "user", userID, "error", err)
	}
	_ = s.audit(r.Context(), actor.UserID, "user_disable", userID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.user_disabled", "", userID)
		return
	}
	s.renderAdmin(w, r, "admin.flash.user_disabled", "")
}

func (s *Server) handleUserEnable(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if !s.requireManageRoleTarget(w, r, user) {
		return
	}
	status := auth.StatusActive
	message := "admin.flash.user_enabled"
	if user.PasswordHash == "" {
		status = auth.StatusInvited
		message = "admin.flash.user_invited"
	}
	if err := s.store.SetUserStatus(r.Context(), userID, status); err != nil {
		s.adminError(w, r, "admin.error.enable_user")
		return
	}
	if err := s.manager.EnableLLMKey(r.Context(), userID); err != nil {
		s.log.Warn("enable user LLM key failed", "user", userID, "error", err)
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_enable", userID, user.Username, "")
	if r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, message, "", userID)
		return
	}
	s.renderAdmin(w, r, message, "")
}

// handleUserBudget stores a per-user LLM budget override from the admin
// account page. An empty value clears the override so the user follows the
// gateway default; 0 disables the cap for that user. Only user.manage actors
// reach this handler, and the route requires the usual admin CSRF token.
func (s *Server) handleUserBudget(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if !s.requireManageRoleTarget(w, r, user) {
		return
	}
	raw := strings.TrimSpace(r.FormValue("budget_usd"))
	var budget *float64
	if raw != "" {
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > 999999999999 {
			s.adminError(w, r, "admin.error.invalid_budget")
			return
		}
		budget = &value
	}
	if err := s.store.SetUserLLMBudget(r.Context(), userID, budget); err != nil {
		s.adminError(w, r, "admin.error.save_budget", err)
		return
	}
	if err := s.manager.SyncLLMUserBudget(r.Context(), userID); err != nil {
		s.log.Warn("sync user LLM budget failed", "user", userID, "error", err)
	}
	detail := "budget_usd=default"
	if budget != nil {
		detail = "budget_usd=" + strconv.FormatFloat(*budget, 'f', -1, 64)
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "user_budget_update", userID, user.Username, detail)
	s.renderAdminUser(w, r, "admin.flash.budget_updated", "", userID)
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	actor := sessionFrom(r)
	if actor.UserID == userID {
		s.adminError(w, r, "admin.error.self_delete")
		return
	}
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if !s.requireManageRoleTarget(w, r, user) {
		return
	}
	// Check the guard before any destructive external step, so a refused
	// deletion leaves the account completely untouched.
	if err := s.guardUserRemoval(r, actor.User, user); err != nil {
		s.adminError(w, r, roleGuardKey(err))
		return
	}

	// Close proxied connections first so the instance can be stopped even
	// while a browser is still attached.
	s.closeUserConnections(userID)
	instances, err := s.store.ListInstancesByUser(r.Context(), userID)
	if err != nil {
		s.adminError(w, r, "admin.error.delete_user", err)
		return
	}
	for _, instance := range instances {
		if instance.State == string(runtime.StatusRunning) {
			if err := s.manager.StopForced(r.Context(), instance.ID); err != nil {
				s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("stop instance %s: %w", instance.ID, err))
				return
			}
		}
		// Delete removes the container, network, volume and config files, then
		// the instance row. A failure leaves the user record in place so the
		// same request can be retried.
		if err := s.manager.Delete(r.Context(), instance.ID); err != nil {
			s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("remove instance %s: %w", instance.ID, err))
			return
		}
	}

	// Shared-key deployments no-op here; per-user backends revoke the key and
	// remove the remote user/budget before local rows are touched.
	if err := s.manager.DeleteLLMKey(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.delete_user", fmt.Errorf("revoke LLM key: %w", err))
		return
	}

	// The user record is deleted last, only after every external resource is
	// gone. The transaction also removes passkeys, ceremonies, sessions, setup
	// tokens, stored LLM keys and any leftover instance rows.
	if err := s.store.DeleteUser(r.Context(), userID); err != nil {
		s.adminError(w, r, "admin.error.delete_user", err)
		return
	}
	if err := s.audit(r.Context(), actor.UserID, "user_delete", userID, user.Username, ""); err != nil {
		s.log.Warn("write user delete audit entry failed", "user", userID, "error", err)
	}
	s.renderAdmin(w, r, "admin.flash.user_deleted", "")
}
