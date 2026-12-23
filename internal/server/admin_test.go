package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

func TestAdminCSRFAndAuthorization(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	admin := login(t, e, "admin", e.password)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", resp.StatusCode)
	}
	// Create a member directly to test the admin boundary.
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "member", "member password 123")
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin status = %d", resp.StatusCode)
	}
}

func checkAdminConsoleLayout(t *testing.T, console string) {
	t.Helper()
	if strings.Contains(console, `class="tabs"`) {
		t.Fatal("admin console still has a tab bar")
	}
	for _, want := range []string{
		`href="/niwari/admin/users"`,
		`href="/niwari/admin/roles"`,
		`href="/niwari/admin/audit"`,
		`class="card list-card"`,
	} {
		if !strings.Contains(console, want) {
			t.Fatalf("admin console is missing %q: %s", want, console)
		}
	}
	if strings.Contains(console, `class="summary-row user-row"`) || strings.Contains(console, `class="list-row user-row"`) {
		t.Fatal("admin console should be a destination list, not the account list")
	}
}

func checkAdminUsersListLayout(t *testing.T, body, adminID string) {
	t.Helper()
	if !strings.Contains(body, `class="count-chip"`) {
		t.Fatal("admin users page has no count chip")
	}
	if !strings.Contains(body, `class="list-row user-row"`) {
		t.Fatal("admin users page has no user summary row")
	}
	for _, unwanted := range []string{
		`/users/` + adminID + `/delete"`,
		`/users/` + adminID + `/disable"`,
		`/users/` + adminID + `/setup"`,
		`/admin/instances/`,
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("list page still carries action form %q", unwanted)
		}
	}
	detail := regexp.MustCompile(`href="/niwari/admin/users/(` + adminID + `)"`).FindString(body)
	if detail == "" {
		t.Fatal("user row has no detail link")
	}
}

func checkAdminUserDetailPage(t *testing.T, page, adminID string) {
	t.Helper()
	for _, want := range []string{
		`action="/niwari/admin/users/` + adminID + `/delete"`,
		`action="/niwari/admin/users/` + adminID + `/setup"`,
		`name="view" value="user"`,
		"このユーザーの監査ログ",
		`href="/niwari/admin/users"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("detail page is missing %q", want)
		}
	}
}

func TestAdminUserCentricLayout(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := login(t, e, "admin", e.password)
	resp, console := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	checkAdminConsoleLayout(t, console)

	// The account list stays lean: one summary row per account. Per-user
	// operations live on the detail page only.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("users status = %d", resp.StatusCode)
	}
	checkAdminUsersListLayout(t, body, e.admin)

	// The detail page gathers the account's instances, usage, actions, and
	// its own audit trail in one place.
	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/"+e.admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d", resp.StatusCode)
	}
	checkAdminUserDetailPage(t, page, e.admin)

	// A missing account answers with the error page, not a broken render.
	resp, _ = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users/usr_nope", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing user status = %d", resp.StatusCode)
	}
}

func TestAdminAuditShowsResolvedNames(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client := login(t, e, "admin", e.password)
	_, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, page)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/users", url.Values{"username": {"alice"}, "role": {"member"}, "csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	start := strings.Index(body, `id="audit"`)
	if start < 0 {
		t.Fatal("audit panel is missing")
	}
	panel := body[start:]
	if end := strings.Index(panel, "</section>"); end >= 0 {
		panel = panel[:end]
	}
	for _, want := range []string{"alice", "admin", "ユーザー作成", "ログイン"} {
		if !strings.Contains(panel, want) {
			t.Errorf("audit panel is missing %q", want)
		}
	}
	// Stored IDs must not leak into the rendered log.
	for _, unwanted := range []string{"usr_", "ins_", "aud_"} {
		if strings.Contains(panel, unwanted) {
			t.Errorf("audit panel contains raw ID prefix %q: %s", unwanted, panel)
		}
	}
}

func TestAdminAuditRendersDeletedInstanceTarget(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	if err := e.db.AddAudit(context.Background(), store.AuditLog{ID: "aud_gone", Action: "instance_delete", Target: "ins_gone", TargetName: "alice / opencode", CreatedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	client := login(t, e, "admin", e.password)
	_, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	start := strings.Index(body, `id="audit"`)
	if start < 0 {
		t.Fatal("audit panel is missing")
	}
	panel := body[start:]
	if end := strings.Index(panel, "</section>"); end >= 0 {
		panel = panel[:end]
	}
	// The instance row is gone, but the name captured at write time remains.
	if !strings.Contains(panel, "alice / opencode") || !strings.Contains(panel, "インスタンス削除") {
		t.Fatalf("deleted instance target is not shown: %s", panel)
	}
	if strings.Contains(panel, "ins_gone") {
		t.Fatalf("raw instance ID leaked into the audit panel: %s", panel)
	}
	if !strings.Contains(panel, `href="#i-instances"`) {
		t.Fatalf("instance target has no icon: %s", panel)
	}
}

func createExampleMemberInstance(t *testing.T, e *testEnv) store.Instance {
	t.Helper()
	ctx := context.Background()
	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	if _, err := e.db.CreateUser(ctx, store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive}); err != nil {
		t.Fatal(err)
	}
	service, err := e.db.GetServiceByName(ctx, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := e.cipher.Encrypt("example-container-password")
	if err != nil {
		t.Fatal(err)
	}
	instanceID, _ := ids.New("ins")
	instance, err := e.db.CreateInstance(ctx, store.Instance{
		ID: instanceID, UserID: memberID, ServiceID: service.ID,
		ContainerName: "niwari-opencode-example", VolumeName: "niwari-opencode-example-data",
		NetworkName: "niwari-opencode-example-net", BackendPasswordEnc: enc, State: "stopped",
	})
	if err != nil {
		t.Fatal(err)
	}
	return instance
}

func TestAdminCanViewAnotherUsersContainer(t *testing.T) {
	var gotUser, gotPassword string
	backend := func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPassword, _ = r.BasicAuth()
		_, _ = io.WriteString(w, "ok")
	}
	e := newTestEnv(t, backend)
	ctx := context.Background()
	client := login(t, e, "admin", e.password)
	instance := createExampleMemberInstance(t, e)

	_, adminPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, adminPage)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+instance.ID+"/access", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("access status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// The root proxy now uses example's instance and credentials.
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("proxied status=%d body=%s", resp.StatusCode, body)
	}
	if gotUser != "opencode" || gotPassword != "example-container-password" {
		t.Fatalf("proxied as user=%q password=%q", gotUser, gotPassword)
	}
	if _, err := e.db.GetInstanceByUserService(ctx, e.admin, instance.ServiceID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin instance was created during view-as: %v", err)
	}

	// The admin page marks the target, and exit restores the admin's context.
	_, adminPage = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if !strings.Contains(adminPage, "example") || !strings.Contains(adminPage, "表示中") {
		t.Fatalf("admin page does not show the view-as target: %s", adminPage)
	}
	resp, _ = doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/access/exit", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/admin" {
		t.Fatalf("exit status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	doRequest(t, client, http.MethodGet, e.server.URL+"/", nil)
	if gotPassword == "example-container-password" {
		t.Fatal("still proxying as the target after exit")
	}
}

func TestMemberCannotViewAnotherUsersContainer(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	member := login(t, e, "example", "example password 123")
	resp, _ := doRequest(t, member, http.MethodPost, e.server.URL+"/niwari/admin/instances/ins_anything/access", url.Values{"csrf": {"x"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member access status = %d", resp.StatusCode)
	}
}

func TestDisableRevokesSessionAndSetupToken(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	hash, _ := auth.HashPassword("member password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	tokenID, _ := ids.New("set")
	_ = e.db.CreateSetupToken(context.Background(), store.SetupToken{ID: tokenID, UserID: memberID, TokenHash: auth.HashToken("member-token"), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	member := login(t, e, "member", "member password 123")
	admin := login(t, e, "admin", e.password)
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, body)
	resp, _ := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/disable", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable status = %d", resp.StatusCode)
	}
	resp, _ = doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disabled session status = %d", resp.StatusCode)
	}
	if _, err := e.db.GetSetupToken(context.Background(), auth.HashToken("member-token")); err == nil {
		t.Fatal("setup token remained valid after disable")
	}
}

func TestDisabledUserCannotReceiveSetupURL(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "member", Role: auth.RoleMember, Status: auth.StatusDisabled})
	admin := login(t, e, "admin", e.password)
	_, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, body)
	resp, body := doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/users/"+memberID+"/setup", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "有効化") {
		t.Fatalf("disabled setup status=%d body=%s", resp.StatusCode, body)
	}
}
