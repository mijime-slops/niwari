package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestRolePagesCreateEditAssignAndDelete(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, memberPassword := makeMember(t, e, "alice")

	assertRoleAdminLinkAndList(t, e, admin)
	csrf := assertRoleCreatePage(t, e, admin)
	role := createOpsRole(t, e, admin, csrf)
	detailCSRF := assertRoleAssignDetailPage(t, e, admin, memberID)
	assignRoleAndAssertOverride(t, e, admin, memberID, role.ID, detailCSRF)
	assertUserPermissionsAudit(t, e, memberID)
	assertRoleUpdateRemovesLogsAndRestrictsMember(t, e, admin, memberID, role.ID, memberPassword, detailCSRF)
	assertRoleDeleteCleansAssignmentsAndAudits(t, e, admin, role.ID, detailCSRF)
}

func assertRoleAdminLinkAndList(t *testing.T, e *testEnv, admin *http.Client) {
	t.Helper()
	resp, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `href="/niwari/admin/roles"`) {
		t.Fatalf("admin page has no role link: %d %s", resp.StatusCode, page)
	}
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "admin") || !strings.Contains(body, "member") {
		t.Fatalf("role list = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `href="/niwari/admin/roles/new"`) {
		t.Fatalf("role list has no create link: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, `name="perm" value="`) {
		t.Fatal("role list should stay a summary without inline permission checkboxes")
	}
}

func assertRoleCreatePage(t *testing.T, e *testEnv, admin *http.Client) string {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles/new", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role create page = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `data-perm-search`) {
		t.Fatal("role editor has no permission search")
	}
	if !strings.Contains(body, `<details class="perm-group" data-perm-group>`) ||
		strings.Contains(body, `<details class="perm-group" data-perm-group open`) {
		t.Fatalf("permission groups should be closed by default: %s", body)
	}
	if !strings.Contains(body, `name="perm" value="`+perms.ShellExec+`"`) {
		t.Fatal("create page has no permission checkboxes")
	}
	return csrfFrom(t, body)
}

func createOpsRole(t *testing.T, e *testEnv, admin *http.Client, csrf string) store.Role {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles", url.Values{
		"name": {"ops"}, "description": {"operations"}, "csrf": {csrf},
		"perm": {perms.ShellExec, perms.LogsView},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ops") {
		t.Fatalf("create role = %d %s", resp.StatusCode, body)
	}
	role, err := e.db.GetRoleByName(context.Background(), "ops")
	if err != nil {
		t.Fatal(err)
	}
	if len(role.Permissions) != 2 {
		t.Fatalf("role permissions = %v", role.Permissions)
	}
	return role
}

func assertRoleAssignDetailPage(t *testing.T, e *testEnv, admin *http.Client, memberID string) string {
	t.Helper()
	// Assign it to the member through the account detail form.
	resp, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(detail, `action="/niwari/admin/users/`+memberID+`/roles"`) {
		t.Fatalf("permission form missing: %d", resp.StatusCode)
	}
	if got := strings.Count(detail, `name="override.`); got != len(perms.Catalog()) {
		t.Fatalf("user permission chips = %d, want %d", got, len(perms.Catalog()))
	}
	if !strings.Contains(detail, `name="override.`+perms.ShellExec+`" value="inherit"`) {
		t.Fatal("inherited permission should still submit its inherit state")
	}
	if strings.Contains(detail, `name="add_permission"`) || strings.Contains(detail, `name="add_effect"`) {
		t.Fatal("separate override add picker should be removed")
	}
	if strings.Contains(detail, `data-override-row`) {
		t.Fatal("separate exception list should be removed")
	}
	if !strings.Contains(detail, `perm-editor`) {
		t.Fatal("user permissions should keep the tappable effective-permission chips")
	}
	return csrfFrom(t, detail)
}

func assignRoleAndAssertOverride(t *testing.T, e *testEnv, admin *http.Client, memberID, roleID, csrf string) {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", url.Values{
		"default_role": {auth.RoleMember}, "role": {roleID}, "csrf": {csrf},
		"override." + perms.ShellExec: {"deny"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assign role = %d %s", resp.StatusCode, body)
	}
	overrides, _ := e.db.ListPermissionOverrides(context.Background())
	if len(overrides) != 1 || overrides[0].Permission != perms.ShellExec || overrides[0].Effect != "deny" {
		t.Fatalf("override was not saved: %+v", overrides)
	}
	if !strings.Contains(body, `class="perm-chip is-deny is-override" data-perm-chip`) ||
		!strings.Contains(body, `data-permission="`+perms.ShellExec+`"`) ||
		!strings.Contains(body, `name="override.`+perms.ShellExec+`" value="deny"`) ||
		!strings.Contains(body, `aria-label="シェル実行を継承に戻す" title="継承">`) {
		t.Fatalf("saved override is not shown as a tappable deny chip: %s", body)
	}
}

func assertUserPermissionsAudit(t *testing.T, e *testEnv, memberID string) {
	t.Helper()
	// The audit row names the actor and the target and records the change.
	logs, err := e.db.ListAuditByUser(context.Background(), memberID, 50)
	if err != nil {
		t.Fatal(err)
	}
	var audited *store.AuditLog
	for i := range logs {
		if logs[i].Action == "user_permissions_update" {
			audited = &logs[i]
			break
		}
	}
	if audited == nil {
		t.Fatal("user_permissions_update audit entry missing")
	}
	if audited.ActorName != "admin" || audited.TargetName != "alice" {
		t.Fatalf("audit actor/target = %q/%q", audited.ActorName, audited.TargetName)
	}
	if !strings.Contains(audited.Detail, "roles=member,ops") || !strings.Contains(audited.Detail, "deny="+perms.ShellExec) {
		t.Fatalf("audit detail = %q", audited.Detail)
	}
}

func assertRoleUpdateRemovesLogsAndRestrictsMember(t *testing.T, e *testEnv, admin *http.Client, memberID, roleID, memberPassword, csrf string) {
	t.Helper()
	// Removing logs.view from the role takes the console away again.
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+roleID, url.Values{
		"name": {"ops"}, "description": {"operations"}, "csrf": {csrf}, "perm": {perms.ShellExec},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update role = %d %s", resp.StatusCode, body)
	}
	logs, _ := e.db.ListAudit(context.Background(), 50)
	var updated bool
	for _, entry := range logs {
		if entry.Action == "role_update" && entry.Target == roleID && strings.Contains(entry.Detail, "removed="+perms.LogsView) {
			updated = true
		}
	}
	if !updated {
		t.Fatal("role_update audit entry with permission diff missing")
	}
	member := login(t, e, "alice", memberPassword)
	if resp, _ := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("role edit did not apply immediately: %d", resp.StatusCode)
	}
}

func assertRoleDeleteCleansAssignmentsAndAudits(t *testing.T, e *testEnv, admin *http.Client, roleID, csrf string) {
	t.Helper()
	// Delete: assignments go away and the role page no longer lists it.
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles/"+roleID+"/delete", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK || strings.Contains(body, ">ops<") {
		t.Fatalf("delete role = %d %s", resp.StatusCode, body)
	}
	assignments, _ := e.db.ListRoleAssignments(context.Background())
	if len(assignments) != 0 {
		t.Fatalf("assignments survived role deletion: %+v", assignments)
	}
	logs, _ := e.db.ListAudit(context.Background(), 50)
	var deleted bool
	for _, entry := range logs {
		if entry.Action == "role_delete" && entry.Target == roleID && entry.TargetName == "ops" {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("role_delete audit entry missing")
	}
}

func TestPermissionEditorsUseCompactExceptionAndAccordionLayout(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, _ := makeMember(t, e, "alice")
	role := makeRole(t, e, "ops", perms.ShellExec, perms.LogsView)

	assertCompactRoleEditor(t, e, admin, role.ID)
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{
		perms.LogsView: "allow",
		perms.UserRead: "deny",
	})
	csrf := assertCompactUserPermissionChips(t, e, admin, memberID)
	saveOverridesAndAssertCompact(t, e, admin, memberID, csrf)
}

func assertCompactRoleEditor(t *testing.T, e *testEnv, admin *http.Client, roleID string) {
	t.Helper()
	resp, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles/"+roleID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role edit page = %d", resp.StatusCode)
	}
	if !strings.Contains(page, `data-perm-search`) || !strings.Contains(page, `data-perm-count>1/1`) {
		t.Fatalf("role editor does not expose search and group counts: %s", page)
	}
	if strings.Contains(page, `<details class="perm-group" data-perm-group open`) {
		t.Fatal("role permission groups should start collapsed")
	}
}

func assertCompactUserPermissionChips(t *testing.T, e *testEnv, admin *http.Client, memberID string) string {
	t.Helper()
	_, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	csrf := csrfFrom(t, detail)
	if got := strings.Count(detail, `name="override.`); got != len(perms.Catalog()) {
		t.Fatalf("user permission chips = %d, want %d", got, len(perms.Catalog()))
	}
	if !containsAll(detail,
		`class="perm-chip is-allow is-override" data-perm-chip`,
		`data-permission="`+perms.LogsView+`"`,
		`class="perm-chip is-deny is-override" data-perm-chip`,
		`data-permission="`+perms.UserRead+`"`) {
		t.Fatalf("existing overrides are not shown on their chips: %s", detail)
	}
	if !strings.Contains(detail, `class="perm-chip is-allow is-inherited" data-perm-chip`) ||
		!strings.Contains(detail, `data-permission="`+perms.ShellExec+`"`) {
		t.Fatalf("inherited permission is not shown as an inherited chip: %s", detail)
	}
	if !strings.Contains(detail, `perm-editor`) || !strings.Contains(detail, `>シェル実行</span>`) {
		t.Fatalf("effective permission chips are missing: %s", detail)
	}
	if strings.Contains(detail, `perm-chip-editor-hint`) ||
		strings.Contains(detail, `perm-chip-effect`) ||
		strings.Contains(detail, `perm-chip-source`) ||
		strings.Contains(detail, `data-label-`) ||
		strings.Contains(detail, `チップをタップすると上書きを切り替えます`) {
		t.Fatal("permission chip states must be conveyed visually rather than by labels or hints")
	}
	return csrf
}

func saveOverridesAndAssertCompact(t *testing.T, e *testEnv, admin *http.Client, memberID, csrf string) {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", url.Values{
		"default_role":                {auth.RoleMember},
		"csrf":                        {csrf},
		"override." + perms.LogsView:  {"inherit"},
		"override." + perms.UserRead:  {"deny"},
		"override." + perms.ShellExec: {"allow"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update exceptions = %d %s", resp.StatusCode, body)
	}
	overrides, _ := e.db.ListPermissionOverrides(context.Background())
	got := map[string]string{}
	for _, override := range overrides {
		got[override.Permission] = override.Effect
	}
	if len(got) != 2 || got[perms.UserRead] != "deny" || got[perms.ShellExec] != "allow" {
		t.Fatalf("overrides after edit = %v", got)
	}
	if _, ok := got[perms.LogsView]; ok {
		t.Fatal("setting an exception back to inherit did not remove it")
	}
}

func TestPermissionAndOverrideChipsExposeToggleState(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, _ := makeMember(t, e, "alice")
	role := makeRole(t, e, "ops", perms.ShellExec, perms.LogsView)
	catalog := perms.Catalog()

	assertRoleEditorChipToggleStates(t, e, admin, role.ID, catalog)
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{
		perms.LogsView: "allow",
		perms.UserRead: "deny",
	})
	csrf := assertUserChipToggleStates(t, e, admin, memberID)
	saveToggledOverridesAndAssert(t, e, admin, memberID, csrf)
	assertAdminJSChipBehavior(t)
	assertAdminCSSChipRules(t)
}

func assertRoleEditorChipToggleStates(t *testing.T, e *testEnv, admin *http.Client, roleID string, catalog []perms.Definition) {
	t.Helper()
	resp, page := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles/"+roleID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role edit page = %d", resp.StatusCode)
	}
	if got := strings.Count(page, `data-perm-item`); got != len(catalog) {
		t.Fatalf("role editor renders %d chips, want %d", got, len(catalog))
	}
	if !strings.Contains(page, `class="perm-toggle is-on"`) ||
		!strings.Contains(page, `name="perm" value="`+perms.ShellExec+`" checked`) {
		t.Fatalf("selected permission chip does not expose its on state: %s", page)
	}
	if !strings.Contains(page, `class="perm-toggle"`) ||
		!strings.Contains(page, `name="perm" value="deploy.request"`) {
		t.Fatalf("unselected permission chip does not expose its off state: %s", page)
	}
	if !strings.Contains(page, `data-perm-count>0/4`) || !strings.Contains(page, `data-perm-count>1/1`) {
		t.Fatalf("role editor group counts are missing: %s", page)
	}
}

func assertUserChipToggleStates(t *testing.T, e *testEnv, admin *http.Client, memberID string) string {
	t.Helper()
	_, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if !containsAll(detail,
		`class="perm-chip is-allow is-override" data-perm-chip`,
		`data-permission="`+perms.LogsView+`"`,
		`class="perm-toggle" data-perm-chip-toggle aria-pressed="true"`,
		`name="override.`+perms.LogsView+`" value="allow"`) {
		t.Fatalf("allow override chip does not expose its on state: %s", detail)
	}
	if !containsAll(detail,
		`class="perm-chip is-deny is-override" data-perm-chip`,
		`data-permission="`+perms.UserRead+`"`,
		`class="perm-toggle" data-perm-chip-toggle aria-pressed="false"`,
		`name="override.`+perms.UserRead+`" value="deny"`) {
		t.Fatalf("deny override chip does not expose its off state: %s", detail)
	}
	if !strings.Contains(detail, `data-perm-chip-clear aria-label="ログ閲覧を継承に戻す"`) ||
		!strings.Contains(detail, `data-perm-chip-clear aria-label="ユーザー閲覧を継承に戻す"`) {
		t.Fatalf("override chips do not include an inherit action: %s", detail)
	}
	if !strings.Contains(detail, `class="perm-chip is-allow is-inherited" data-perm-chip`) ||
		!strings.Contains(detail, `data-permission="`+perms.ShellExec+`"`) ||
		!strings.Contains(detail, `name="override.`+perms.ShellExec+`" value="inherit"`) {
		t.Fatalf("inherited permission is not rendered on its chip: %s", detail)
	}
	return csrfFrom(t, detail)
}

func saveToggledOverridesAndAssert(t *testing.T, e *testEnv, admin *http.Client, memberID, csrf string) {
	t.Helper()
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", url.Values{
		"default_role":               {auth.RoleMember},
		"csrf":                       {csrf},
		"override." + perms.LogsView: {"allow"},
		"override." + perms.UserRead: {"deny"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save toggled overrides = %d %s", resp.StatusCode, body)
	}
	overrides, _ := e.db.ListPermissionOverrides(context.Background())
	got := map[string]string{}
	for _, override := range overrides {
		got[override.Permission] = override.Effect
	}
	if got[perms.LogsView] != "allow" || got[perms.UserRead] != "deny" {
		t.Fatalf("toggled overrides = %v", got)
	}
}

func assertAdminJSChipBehavior(t *testing.T) {
	t.Helper()
	js, err := assets.ReadFile("static/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`chip.classList.toggle("is-allow", effective);`,
		`chip.classList.toggle("is-deny", !effective);`,
		`toggle.classList.toggle("is-on", effective);`,
		`toggle.setAttribute("aria-pressed", effective ? "true" : "false");`,
		`chip.classList.toggle("is-override", override !== "inherit");`,
		`chip.classList.toggle("is-inherited", override === "inherit");`,
		`if (hidden instanceof HTMLInputElement) hidden.value = override;`,
		`if (clear instanceof HTMLElement) clear.hidden = override === "inherit";`,
		`counter.textContent = selected + "/" + chips.length;`,
		`counter.textContent = template.replace("%d", String(count));`,
	} {
		if !strings.Contains(string(js), want) {
			t.Errorf("admin.js is missing chip behavior %q", want)
		}
	}
	for _, unwanted := range []string{`data-perm-chip-effect`, `data-perm-chip-source`, `data.labelOverride`} {
		if strings.Contains(string(js), unwanted) {
			t.Errorf("admin.js still updates removed chip label %q", unwanted)
		}
	}
}

func assertAdminCSSChipRules(t *testing.T) {
	t.Helper()
	css, err := assets.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`.perm-toggle.is-on {`,
		`.perm-toggle:focus-within, .perm-toggle:focus-visible {`,
		`[hidden], .perm-clear[hidden], .perm-toggle[hidden] { display: none !important; }`,
		`.perm-chip.is-allow.is-inherited, .perm-chip.is-allow.is-choice {`,
		`.perm-chip.is-allow.is-override {`,
		`background: var(--accent);`,
		`.perm-chip.is-deny.is-inherited, .perm-chip.is-deny.is-choice {`,
		`border-style: dashed;`,
		`color: var(--faint);`,
		`.perm-chip.is-deny.is-override {`,
		`border-color: var(--danger);`,
		`text-decoration: line-through;`,
		`.perm-clear {`,
		`overflow-wrap: anywhere;`,
		`[data-tooltip]::after {`,
		`[data-tooltip][data-tip-open]::after {`,
		`.perm-chip.is-disabled { opacity: 0.55; cursor: not-allowed; }`,
	} {
		if !strings.Contains(string(css), want) {
			t.Errorf("style.css is missing tappable chip rule %q", want)
		}
	}
	for _, unwanted := range []string{`.perm-chip-editor-hint`, `.perm-chip-effect`, `.perm-chip-source`} {
		if strings.Contains(string(css), unwanted) {
			t.Errorf("style.css still contains removed chip label %q", unwanted)
		}
	}
}

func TestAllPermissionsCanBeSetOverriddenAndConfirmed(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	admin := login(t, e, "admin", e.password)
	memberID, _ := makeMember(t, e, "alice")
	catalog := perms.Catalog()
	if len(catalog) == 0 {
		t.Fatal("permission catalog is empty")
	}

	csrf := assertRoleCreateListsAllPermissions(t, e, admin, catalog)
	createAllPermissionsRole(t, e, admin, catalog, csrf)
	detailCSRF := assertAllOverrideChipsInherited(t, e, admin, memberID, catalog)
	expected, body := applyAllOverridesAndAssertSaved(t, e, admin, memberID, catalog, detailCSRF)
	assertOverrideChipCounts(t, body, catalog, expected)
	clearAllOverridesAndAssertInherited(t, e, admin, memberID, catalog, detailCSRF)
}

func assertRoleCreateListsAllPermissions(t *testing.T, e *testEnv, admin *http.Client, catalog []perms.Definition) string {
	t.Helper()
	resp, createPage := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/roles/new", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role new page = %d", resp.StatusCode)
	}
	if got := strings.Count(createPage, `name="perm" value="`); got != len(catalog) {
		t.Fatalf("role editor renders %d permission checkboxes, want %d", got, len(catalog))
	}
	for _, def := range catalog {
		if !strings.Contains(createPage, `name="perm" value="`+def.ID+`"`) {
			t.Fatalf("role editor is missing %q", def.ID)
		}
	}
	return csrfFrom(t, createPage)
}

func createAllPermissionsRole(t *testing.T, e *testEnv, admin *http.Client, catalog []perms.Definition, csrf string) {
	t.Helper()
	create := url.Values{"name": {"all"}, "description": {"all permissions"}, "csrf": {csrf}}
	for _, def := range catalog {
		create.Add("perm", def.ID)
	}
	resp, created := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/roles", create)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create all-permissions role = %d %s", resp.StatusCode, created)
	}
	role, err := e.db.GetRoleByName(context.Background(), "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(role.Permissions) != len(catalog) {
		t.Fatalf("role permissions = %d, want %d: %v", len(role.Permissions), len(catalog), role.Permissions)
	}
	for _, def := range catalog {
		if !strings.Contains(created, `name="perm" value="`+def.ID+`" checked`) {
			t.Fatalf("saved role page does not confirm %q as selected", def.ID)
		}
	}
}

func assertAllOverrideChipsInherited(t *testing.T, e *testEnv, admin *http.Client, memberID string, catalog []perms.Definition) string {
	t.Helper()
	_, detail := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users/"+memberID, nil)
	if got := strings.Count(detail, `name="override.`); got != len(catalog) {
		t.Fatalf("effective permission chips render %d chips, want %d", got, len(catalog))
	}
	if strings.Contains(detail, `name="add_permission"`) || strings.Contains(detail, `data-override-row`) {
		t.Fatal("old override picker/list should not be rendered")
	}
	for _, def := range catalog {
		if !strings.Contains(detail, `name="override.`+def.ID+`" value="inherit"`) {
			t.Fatalf("inherited permission %q is missing its inherit field", def.ID)
		}
		if !strings.Contains(detail, `class="perm-chip is-allow is-inherited" data-perm-chip`) &&
			!strings.Contains(detail, `class="perm-chip is-deny is-inherited" data-perm-chip`) {
			t.Fatalf("inherited permission %q is not rendered as an inherited chip", def.ID)
		}
	}
	return csrfFrom(t, detail)
}

func applyAllOverridesAndAssertSaved(t *testing.T, e *testEnv, admin *http.Client, memberID string, catalog []perms.Definition, csrf string) (map[string]string, string) {
	t.Helper()
	update := url.Values{"default_role": {auth.RoleMember}, "csrf": {csrf}}
	expected := map[string]string{}
	for i, def := range catalog {
		effect := "allow"
		if i%2 == 1 {
			effect = "deny"
		}
		expected[def.ID] = effect
		update.Set("override."+def.ID, effect)
	}
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", update)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save all overrides = %d %s", resp.StatusCode, body)
	}
	overrides, err := e.db.ListPermissionOverrides(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{}
	for _, override := range overrides {
		stored[override.Permission] = override.Effect
	}
	if len(stored) != len(catalog) {
		t.Fatalf("stored overrides = %d, want %d", len(stored), len(catalog))
	}
	if got := strings.Count(body, `name="override.`); got != len(catalog) {
		t.Fatalf("override chips = %d, want %d", got, len(catalog))
	}
	for _, def := range catalog {
		if stored[def.ID] != expected[def.ID] {
			t.Fatalf("override %q = %q, want %q", def.ID, stored[def.ID], expected[def.ID])
		}
		if !strings.Contains(body, `name="override.`+def.ID+`" value="`+expected[def.ID]+`"`) {
			t.Fatalf("saved override %q is not on its chip field", def.ID)
		}
	}
	return expected, body
}

func assertOverrideChipCounts(t *testing.T, body string, catalog []perms.Definition, expected map[string]string) {
	t.Helper()
	allowCount := 0
	for _, effect := range expected {
		if effect == "allow" {
			allowCount++
		}
	}
	if got := strings.Count(body, `is-allow is-override`); got != allowCount {
		t.Fatalf("allow override chips = %d, want %d", got, allowCount)
	}
	if got := strings.Count(body, `is-deny is-override`); got != len(catalog)-allowCount {
		t.Fatalf("deny override chips = %d, want %d", got, len(catalog)-allowCount)
	}
	if got := strings.Count(body, `aria-pressed="true"`); got < allowCount {
		t.Fatalf("allow chips lose aria-pressed=true: got %d, want at least %d", got, allowCount)
	}
	if got := strings.Count(body, `data-perm-chip-clear`); got != len(catalog) {
		t.Fatalf("inherit clear buttons = %d, want %d", got, len(catalog))
	}
}

func clearAllOverridesAndAssertInherited(t *testing.T, e *testEnv, admin *http.Client, memberID string, catalog []perms.Definition, csrf string) {
	t.Helper()
	// Clearing every exception returns the account to pure role inheritance.
	clear := url.Values{"default_role": {auth.RoleMember}, "csrf": {csrf}}
	for _, def := range catalog {
		clear.Set("override."+def.ID, "inherit")
	}
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/roles", clear)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clear all overrides = %d %s", resp.StatusCode, body)
	}
	overrides, _ := e.db.ListPermissionOverrides(context.Background())
	if len(overrides) != 0 {
		t.Fatalf("overrides survived clearing: %+v", overrides)
	}
	if got := strings.Count(body, `is-inherited`); got != len(catalog) {
		t.Fatalf("inherited chips after clearing = %d, want %d", got, len(catalog))
	}
	for _, def := range catalog {
		if !strings.Contains(body, `name="override.`+def.ID+`" value="inherit"`) {
			t.Fatalf("cleared permission %q did not return to inherit", def.ID)
		}
	}
	if strings.Contains(body, `data-perm-chip-clear aria-label="デプロイ申請を継承に戻す" title="継承">`) {
		// The clear button must be hidden when the chip has no override.
		t.Fatal("inherited chip still exposes an active clear button")
	}
	if !strings.Contains(body, `data-perm-chip-clear aria-label="デプロイ申請を継承に戻す" title="継承" hidden>`) {
		t.Fatal("inherited chip clear button is not hidden")
	}
	if strings.Contains(body, `data-override-row`) {
		t.Fatal("cleared overrides are still rendered as old rows")
	}
}
