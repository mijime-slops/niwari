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

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.render(w, r, http.StatusOK, "admin.html", data)
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminUsers(r, &data)
	s.render(w, r, http.StatusOK, "admin_users.html", data)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminAudit(r, &data)
	s.render(w, r, http.StatusOK, "admin_audit.html", data)
}

func (s *Server) handleAdminAccess(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.translatedMessage(r, "flash")
	s.fillAdminAccess(r, &data)
	s.render(w, r, http.StatusOK, "admin_access.html", data)
}

// fillAdminUsers loads the admin user list rows. The caller's permissions
// decide whether the list is loaded at all.
func (s *Server) fillAdminUsers(r *http.Request, data *viewData) {
	ctx := r.Context()
	session := sessionFrom(r)
	if !sessionCanAny(session, perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin) {
		return
	}
	data.Users, _ = s.store.ListUsers(ctx)
	data.Instances, _ = s.store.ListInstanceViews(ctx)
	data.UserRows = adminUserRows(data.Users, data.Instances)
}

// fillAdminAudit loads the global audit log and resolves stored IDs to the
// names shown in its rows.
func (s *Server) fillAdminAudit(r *http.Request, data *viewData) {
	ctx := r.Context()
	session := sessionFrom(r)
	if !sessionCan(session, perms.LogsView) {
		return
	}
	var users []store.User
	var instances []store.InstanceView
	if sessionCanAny(session, perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin) {
		users, _ = s.store.ListUsers(ctx)
		instances, _ = s.store.ListInstanceViews(ctx)
	}
	logs, _ := s.store.ListAudit(ctx, 50)
	data.Audit = s.auditEntries(r, logs, users, instances)
}

// fillAdminAccess loads the global access log and resolves stored IDs to the
// names shown in its rows. Access rows stay out of the audit page and vice versa.
func (s *Server) fillAdminAccess(r *http.Request, data *viewData) {
	ctx := r.Context()
	session := sessionFrom(r)
	if !sessionCan(session, perms.LogsView) {
		return
	}
	var users []store.User
	var instances []store.InstanceView
	if sessionCanAny(session, perms.UserRead, perms.UserManage, perms.RoleManage, perms.SecretAdmin) {
		users, _ = s.store.ListUsers(ctx)
		instances, _ = s.store.ListInstanceViews(ctx)
	}
	logs, _ := s.store.ListAccess(ctx, 50)
	data.Access = s.accessEntries(r, logs, users, instances)
}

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

func (s *Server) handleInstanceStart(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.instanceForActor(w, r, id); !ok {
		return
	}
	if err := s.manager.Start(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.start_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_start", id, s.instanceAuditTarget(r.Context(), id), "")
	s.renderAdminAfterInstance(w, r, "admin.flash.instance_started", id)
}

func (s *Server) handleInstanceStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.instanceForActor(w, r, id); !ok {
		return
	}
	if err := s.manager.Stop(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.stop_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_stop", id, s.instanceAuditTarget(r.Context(), id), "")
	s.renderAdminAfterInstance(w, r, "admin.flash.instance_stopped", id)
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.instanceForActor(w, r, id); !ok {
		return
	}
	// Capture the label and the owning account before the row disappears; the
	// audit entry and the response page must both stay meaningful afterwards.
	targetName := s.instanceAuditTarget(r.Context(), id)
	owner := ""
	if view, err := s.store.GetInstanceView(r.Context(), id); err == nil {
		owner = view.UserID
	}
	if err := s.manager.Delete(r.Context(), id); err != nil {
		s.adminError(w, r, "admin.error.delete_failed", err)
		return
	}
	actor := sessionFrom(r)
	_ = s.audit(r.Context(), actor.UserID, "instance_delete", id, targetName, "")
	if owner != "" && r.FormValue("view") == "user" {
		s.renderAdminUser(w, r, "admin.flash.instance_deleted", "", owner)
		return
	}
	s.renderAdmin(w, r, "admin.flash.instance_deleted", "")
}

// renderAdminAfterInstance answers an instance action from the account page
// by re-rendering that account, so the admin stays where the button was.
func (s *Server) renderAdminAfterInstance(w http.ResponseWriter, r *http.Request, flashKey, instanceID string) {
	if r.FormValue("view") != "user" {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	view, err := s.store.GetInstanceView(r.Context(), instanceID)
	if err != nil {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	s.renderAdminUser(w, r, flashKey, "", view.UserID)
}

// handleInstanceAccess lets an admin proxy another user's container. The
// session keeps acting as the admin for authorization and auditing, while
// service resolution and acquisition use the target user.
func (s *Server) handleInstanceAccess(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	instance, err := s.store.GetInstance(r.Context(), r.PathValue("id"))
	if err != nil {
		s.adminError(w, r, "admin.error.instance_not_found")
		return
	}
	target, err := s.store.GetUser(r.Context(), instance.UserID)
	if err != nil {
		s.adminError(w, r, "admin.error.user_not_found")
		return
	}
	if target.ID != session.UserID && !sessionCan(session, perms.UserRead) {
		s.permissionDeniedPage(w, r)
		return
	}
	if target.Status != auth.StatusActive {
		s.adminError(w, r, "admin.error.inactive_target")
		return
	}
	service, err := s.store.GetService(r.Context(), instance.ServiceID)
	if err != nil {
		s.adminError(w, r, "admin.error.service_not_found")
		return
	}
	if target.ID == session.UserID {
		// Opening one's own instance is a normal service entry, not view-as.
		_ = s.store.SetSessionViewAs(r.Context(), session.ID, "", "")
		http.Redirect(w, r, s.serviceEntry(service.Name), http.StatusSeeOther)
		return
	}
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, target.ID, service.Name); err != nil {
		s.log.Error("set view-as failed", "admin", session.UserID, "target", target.ID, "error", err)
		s.adminError(w, r, "admin.error.access_start")
		return
	}
	_ = s.audit(r.Context(), session.UserID, "admin_instance_access", target.ID, target.Username, service.Name)
	http.Redirect(w, r, s.serviceEntry(service.Name), http.StatusSeeOther)
}

// serviceEntry is the URL that opens a service for the session's effective
// user: "/" for root services, the mount path otherwise.
func (s *Server) serviceEntry(name string) string {
	if def, ok := s.cfg.ServiceByName(name); ok && def.Path != "/" {
		return def.Path
	}
	return "/"
}

func (s *Server) handleInstanceAccessExit(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	target := session.ViewAsUserID
	targetName := ""
	if session.ViewAsUser != nil {
		targetName = session.ViewAsUser.Username
	} else if target != "" {
		if user, err := s.store.GetUser(r.Context(), target); err == nil {
			targetName = user.Username
		}
	}
	if err := s.store.SetSessionViewAs(r.Context(), session.ID, "", ""); err != nil {
		s.log.Error("clear view-as failed", "admin", session.UserID, "error", err)
		s.adminError(w, r, "admin.error.access_end")
		return
	}
	if target != "" {
		_ = s.audit(r.Context(), session.UserID, "admin_instance_access_end", target, targetName, "")
	}
	http.Redirect(w, r, "/niwari/admin", http.StatusSeeOther)
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request, key string, args ...any) {
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, key, args...)
	s.render(w, r, http.StatusBadRequest, "error.html", data)
}

// permissionDeniedPage renders the standard 403 page.
func (s *Server) permissionDeniedPage(w http.ResponseWriter, r *http.Request) {
	data := s.viewDataFor(r, sessionFrom(r))
	data.Error = s.tr(r, "error.permission_denied")
	s.render(w, r, http.StatusForbidden, "error.html", data)
}

// instanceForActor loads an instance and checks that the actor may operate on
// it. A user who can read users may act on anybody's instance; otherwise the
// instance must belong to the actor. This keeps a custom role that only holds
// instance.start from reaching another account's containers by guessing IDs.
func (s *Server) instanceForActor(w http.ResponseWriter, r *http.Request, id string) (store.InstanceView, bool) {
	view, err := s.store.GetInstanceView(r.Context(), id)
	if err != nil {
		s.adminError(w, r, "admin.error.instance_not_found")
		return view, false
	}
	session := sessionFrom(r)
	if view.UserID != session.UserID && !sessionCan(session, perms.UserRead) {
		s.permissionDeniedPage(w, r)
		return view, false
	}
	return view, true
}

func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, flashKey, setupURL string) {
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.SetupURL = setupURL
	s.fillAdminUsers(r, &data)
	s.render(w, r, http.StatusOK, "admin_users.html", data)
}

// renderAdminUser re-renders the account detail page after an action taken
// there. An account that no longer exists (for example one deleted by
// another admin meanwhile) falls back to the list page.
func (s *Server) renderAdminUser(w http.ResponseWriter, r *http.Request, flashKey, setupURL, userID string) {
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		s.renderAdmin(w, r, flashKey, "")
		return
	}
	session := sessionFrom(r)
	data := s.viewDataFor(r, session)
	data.Flash = s.tr(r, flashKey)
	data.SetupURL = setupURL
	s.fillAdminUser(r, &data, &user)
	s.render(w, r, http.StatusOK, "admin_user.html", data)
}

// auditEntry is one audit row ready to render: stored IDs are replaced with
// the names an admin recognises.
type auditEntry struct {
	CreatedAt   int64
	ActorName   string
	Action      string
	ActionLabel string
	Tone        string
	TargetName  string
	TargetKind  string
	Detail      string
}

func (s *Server) auditEntries(r *http.Request, logs []store.AuditLog, users []store.User, instances []store.InstanceView) []auditEntry {
	usernames := make(map[string]string, len(users))
	for _, user := range users {
		usernames[user.ID] = user.Username
	}
	instanceLabels := make(map[string]string, len(instances))
	for _, instance := range instances {
		instanceLabels[instance.ID] = instance.Username + " / " + instance.Service
	}
	entries := make([]auditEntry, 0, len(logs))
	for _, log := range logs {
		actor := log.ActorName
		if actor == "" {
			actor = usernames[log.UserID]
		}
		if actor == "" {
			actor = log.UserID
		}
		kind := auditTargetKind(log.Action)
		target := log.TargetName
		if target == "" {
			switch kind {
			case "user":
				target = usernames[log.Target]
			case "instance":
				target = instanceLabels[log.Target]
			}
		}
		if target == "" {
			target = log.Target
		}
		detail := log.Detail
		if label, ok := instanceLabels[detail]; ok {
			detail = label
		}
		if detail == target || detail == log.Target {
			detail = ""
		}
		entries = append(entries, auditEntry{
			CreatedAt:   log.CreatedAt,
			ActorName:   actor,
			Action:      log.Action,
			ActionLabel: s.auditActionLabel(r, log.Action),
			Tone:        auditTone(log.Action),
			TargetName:  target,
			TargetKind:  kind,
			Detail:      detail,
		})
	}
	return entries
}

// accessEntries adapts access rows to the same table row shape as audit
// rows; actor names come from the users join and target names from the
// names captured when the request was logged.
func (s *Server) accessEntries(r *http.Request, logs []store.AccessLog, users []store.User, instances []store.InstanceView) []auditEntry {
	auditLogs := make([]store.AuditLog, len(logs))
	for i, log := range logs {
		auditLogs[i] = store.AuditLog{
			ID: log.ID, UserID: log.UserID, ActorName: log.ActorName, Action: log.Action,
			Target: log.Target, TargetName: log.TargetName, Detail: log.Detail, CreatedAt: log.CreatedAt,
		}
	}
	return s.auditEntries(r, auditLogs, users, instances)
}

// auditTargetKind says how the target should be presented. The stored target
// is an ID for user and instance actions and free text for the rest.
func auditTargetKind(action string) string {
	switch {
	case strings.HasPrefix(action, "instance_"), action == "shell_exec", strings.HasPrefix(action, "transfer_"):
		return "instance"
	case action == "csrf_reject":
		return "path"
	case strings.HasPrefix(action, "user_"),
		strings.HasPrefix(action, "secret_register"), strings.HasPrefix(action, "secret_overwrite"),
		action == "secret_disable", action == "secret_enable", action == "secret_delete",
		action == "secret_approval_approve", action == "secret_approval_reject",
		action == "login", action == "login_failed", action == "logout", action == "password_setup",
		action == "admin_instance_access", action == "admin_instance_access_end",
		action == "passkey_registered", action == "passkey_deleted", action == "passkey_login":
		return "user"
	case strings.HasPrefix(action, "role_"):
		return "role"
	}
	return ""
}

func auditTone(action string) string {
	switch action {
	case "user_disable", "user_delete", "instance_delete", "instance_retention_delete", "transfer_delete", "csrf_reject", "login_failed", "basic_auth_rejected", "passkey_deleted", "role_delete", "secret_delete", "secret_proxy_denied", "secret_approval_reject", "api_token_revoke", "api_token_delete":
		return "danger"
	case "user_create", "instance_start", "admin_instance_access", "passkey_registered", "role_create", "user_permissions_update", "user_budget_update", "secret_register", "secret_overwrite", "secret_approval_approve", "api_token_create":
		return "accent"
	}
	return ""
}

func (s *Server) auditActionLabel(r *http.Request, action string) string {
	key := "audit.action." + action
	if label := s.tr(r, key); label != key {
		return label
	}
	return action
}

// instanceAuditTarget resolves the "user / service" label used in audit rows.
// A failed lookup is not an error: the surrounding action still succeeds.
func (s *Server) instanceAuditTarget(ctx context.Context, id string) string {
	view, err := s.store.GetInstanceView(ctx, id)
	if err != nil {
		return ""
	}
	return view.Username + " / " + view.Service
}

func (s *Server) audit(ctx context.Context, userID, action, target, targetName, detail string) error {
	id, err := ids.New("aud")
	if err != nil {
		return err
	}
	return s.store.AddAudit(ctx, store.AuditLog{ID: id, UserID: userID, Action: action, Target: target, TargetName: targetName, Detail: detail})
}

// sanitizeAccessDetail removes control characters and bounds the detail
// column before it reaches the access table.
func sanitizeAccessDetail(detail string) string {
	detail = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, detail)
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return detail
}

// access writes an access-log row. It never stores request bodies, headers,
// cookies, query strings, credentials or secret values.
func (s *Server) access(ctx context.Context, userID, action, target, targetName, detail string) error {
	id, err := ids.New("acc")
	if err != nil {
		return err
	}
	return s.store.AddAccess(ctx, store.AccessLog{ID: id, UserID: userID, Action: action, Target: target, TargetName: targetName, Detail: sanitizeAccessDetail(detail)})
}
