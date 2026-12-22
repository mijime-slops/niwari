package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
)

func TestNavigationShowsActiveItemAndPermissionGatedLinks(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, password := makeMember(t, e, "alice")
	member := login(t, e, "alice", password)

	_, home := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(home, `class="bottom-link active" href="/niwari/home" aria-current="page"`) {
		t.Fatalf("home navigation is not marked current: %s", home)
	}
	if !strings.Contains(home, `href="/niwari/home/files"`) {
		t.Fatal("member navigation lost the files link")
	}
	if !strings.Contains(home, `href="/niwari/home/settings"`) {
		t.Fatal("member navigation lost the settings link")
	}
	if strings.Contains(home, `href="/niwari/admin"`) || strings.Contains(home, `href="/niwari/admin/deploy"`) {
		t.Fatal("member navigation exposes an admin or deploy link")
	}

	_, files := doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home/files", nil)
	if !strings.Contains(files, `class="bottom-link active" href="/niwari/home/files" aria-current="page"`) {
		t.Fatalf("files navigation is not marked current: %s", files)
	}

	// Revoking transfer.list removes both the home card and the bottom nav link.
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{perms.TransferList: "deny"})
	_, home = doRequest(t, member, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if strings.Contains(home, `href="/niwari/home/files"`) {
		t.Fatalf("home still links files without transfer.list: %s", home)
	}

	admin := login(t, e, "admin", e.password)
	_, console := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if strings.Contains(console, `class="nav-link`) || strings.Contains(console, `class="subnav"`) {
		t.Fatalf("admin console still renders the old tab navigation: %s", console)
	}
	for _, want := range []string{
		`href="/niwari/admin/users"`,
		`href="/niwari/admin/roles"`,
		`href="/niwari/admin/approvals"`,
		`href="/niwari/admin/audit"`,
	} {
		if !strings.Contains(console, want) {
			t.Fatalf("admin console is missing %q: %s", want, console)
		}
	}
}

func TestTransferPageHidesUnpermittedControls(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{
		perms.TransferUpload:   "deny",
		perms.TransferDownload: "deny",
		perms.TransferDelete:   "deny",
	})
	client := login(t, e, "alice", password)
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/files", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("files status = %d", resp.StatusCode)
	}
	for _, want := range []string{`data-can-upload="false"`, `data-can-download="false"`, `data-can-delete="false"`} {
		if !strings.Contains(body, want) {
			t.Errorf("transfer page missing %q", want)
		}
	}
	for _, unwanted := range []string{`id="transfer-drop"`, `id="transfer-file"`, `id="transfer-delete-dialog"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("transfer page exposes unpermitted control %q", unwanted)
		}
	}

	// Download-only keeps the download flag while upload and delete stay out.
	setAccess(t, e, memberID, auth.RoleMember, nil, map[string]string{
		perms.TransferUpload: "deny",
		perms.TransferDelete: "deny",
	})
	_, body = doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/files", nil)
	if !strings.Contains(body, `data-can-download="true"`) || strings.Contains(body, `id="transfer-drop"`) || strings.Contains(body, `id="transfer-delete-dialog"`) {
		t.Fatalf("download-only transfer page rendered the wrong controls: %s", body)
	}
}

func TestNoHintCaptionsOrExplanatorySubtitles(t *testing.T) {
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }, enablePasskeys)
	admin := login(t, e, "admin", e.password)

	expectClean := func(label, body string) {
		t.Helper()
		if strings.Contains(body, `class="hint"`) {
			t.Errorf("%s still renders a hint caption", label)
		}
		for _, unwanted := range []string{
			"ブラウザで使うコーディング環境。",
			"dshのWeb UI。モデルはOtari経由です。",
			"サービスを選択",
			"各サービスはあなた専用のコンテナ",
			"変更はコンテナの次回起動",
			"あなたの全コンテナに起動時",
			"英字またはアンダースコアで始まる",
			"GIT_AUTHOR_NAME",
			"登録した値は暗号化して保存",
			"値は一度登録すると",
			"コンテナからのプロキシ利用が承認",
			"値は暗号化して保存され",
			"パスワードに加えて、生体認証",
			"本人確認のため、現在のパスワード",
			"ユーザー一覧から全体を俯瞰",
			"初期設定URLを発行して",
			"全アカウントの状態",
			"このユーザーだけに適用するLLMの利用上限",
			"空欄でデフォルトに戻ります",
			"このユーザーのために登録したシークレット",
			"このユーザーの全コンテナに起動時",
			"Otariはキーごとのトークン消費数",
			"ロールは操作単位のパーミッション",
			"管理者ロールは常に全パーミッション",
			"状態、最終ログイン、LLM予算",
			"このアカウントに対する管理操作",
			"このアカウントに関わる操作",
			"ホスト側のデプロイエージェント",
		} {
			if strings.Contains(body, unwanted) {
				t.Errorf("%s still renders explanatory text %q", label, unwanted)
			}
		}
	}

	pages := []string{"/niwari/home", "/niwari/home/settings", "/niwari/home/env", "/niwari/home/files", "/niwari/home/secrets", "/niwari/admin", "/niwari/admin/users", "/niwari/admin/approvals", "/niwari/admin/roles", "/niwari/admin/roles/new", "/niwari/admin/audit", "/niwari/admin/access", "/niwari/admin/users/" + e.admin}
	roles, err := e.db.ListRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if role.Name == "admin" {
			pages = append(pages, "/niwari/admin/roles/"+role.ID)
		}
	}
	for _, path := range pages {
		resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d", path, resp.StatusCode)
		}
		expectClean(path, body)
	}

	loginClient := e.client(t)
	_, loginBody := doRequest(t, loginClient, http.MethodGet, e.server.URL+"/niwari/login", nil)
	expectClean("/niwari/login", loginBody)
	if strings.Contains(loginBody, "アカウントは管理者が作成します") {
		t.Fatal("login page still renders the explanatory note")
	}
}

func TestDeployPageHasNoExplanatorySubtitles(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	admin := login(t, e, "admin", e.password)
	resp, body := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/deploy", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deploy status = %d", resp.StatusCode)
	}
	if strings.Contains(body, `class="hint"`) || strings.Contains(body, "ホスト側のデプロイエージェント") {
		t.Fatalf("deploy page still renders explanatory caption: %s", body)
	}
	for _, want := range []string{`action="/niwari/admin/deploy"`, `action="/niwari/admin/deploy/rollback"`} {
		if !strings.Contains(body, want) {
			t.Errorf("deploy page missing admin control %q", want)
		}
	}
	if strings.Contains(body, `action="/niwari/home/deploy/requests"`) {
		t.Fatal("admin deploy page exposes the member request form")
	}
}

func TestAdminSubnavReflectsPermissions(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	logsRole := makeRole(t, e, "auditor", perms.LogsView)
	memberID, password := makeMember(t, e, "auditor")
	setAccess(t, e, memberID, auth.RoleMember, []string{logsRole.ID}, nil)
	client := login(t, e, "auditor", password)

	resp, page := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin page status = %d", resp.StatusCode)
	}
	for _, want := range []string{`href="/niwari/admin/audit"`, `href="/niwari/admin/access"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("auditor cannot reach %q: %s", want, page)
		}
	}
	for _, unwanted := range []string{`href="/niwari/admin/users"`, `href="/niwari/admin/roles"`, `href="/niwari/admin/approvals"`, `href="/niwari/admin/deploy"`} {
		if strings.Contains(page, unwanted) {
			t.Fatalf("auditor sees unpermitted admin navigation %q: %s", unwanted, page)
		}
	}
	resp, audit := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/audit", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(audit, `id="audit"`) {
		t.Fatalf("auditor cannot open the audit page: status=%d body=%s", resp.StatusCode, audit)
	}
	resp, access := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/access", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(access, `id="access"`) {
		t.Fatalf("auditor cannot open the access page: status=%d body=%s", resp.StatusCode, access)
	}
	if resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("auditor reached the users page: %d", resp.StatusCode)
	}
	if strings.Contains(audit, `class="data-table user-table"`) {
		t.Fatal("auditor without user.read sees the user table")
	}
}
