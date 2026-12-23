package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/perms"
)

func TestOldScreenPathsReturnNotFound(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	admin := login(t, e, "admin", e.password)

	oldPaths := []string{
		"/niwari/env",
		"/niwari/env/GIT_AUTHOR_NAME",
		"/niwari/env/GIT_AUTHOR_NAME/delete",
		"/niwari/secrets",
		"/niwari/secrets/approvals/pending-1/approve",
		"/niwari/secrets/api_token/disable",
		"/niwari/secrets/api_token/delete",
		"/niwari/files",
		"/niwari/files/report.pdf",
		"/niwari/deploy",
		"/niwari/deploy/requests",
		"/niwari/deploy/requests/drq_1/approve",
		"/niwari/deploy/rollback",
		"/niwari/deploy/jobs/job_1",
	}
	for _, path := range oldPaths {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			resp, _ := doRequest(t, admin, method, e.server.URL+path, nil)
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s status=%d, want 404", method, path, resp.StatusCode)
			}
			if loc := resp.Header.Get("Location"); loc != "" {
				t.Errorf("%s %s redirected to %q, want explicit 404", method, path, loc)
			}
		}
	}

	// The deploy JSON API keeps its old path.
	resp, _ := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/deploy/api/requests", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deploy API path changed: status=%d", resp.StatusCode)
	}
}

func TestManifestServedPubliclyAndLinked(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	anon := e.client(t)
	resp, body := doRequest(t, anon, http.MethodGet, e.server.URL+"/niwari/manifest.json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest status=%d body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/manifest+json" {
		t.Fatalf("manifest content-type=%q", ct)
	}
	var manifest struct {
		Name            string `json:"name"`
		ShortName       string `json:"short_name"`
		StartURL        string `json:"start_url"`
		Scope           string `json:"scope"`
		Display         string `json:"display"`
		BackgroundColor string `json:"background_color"`
		ThemeColor      string `json:"theme_color"`
		Icons           []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Type    string `json:"type"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
	}
	if err := json.Unmarshal([]byte(body), &manifest); err != nil {
		t.Fatalf("manifest JSON invalid: %v body=%s", err, body)
	}
	if manifest.Name != "Niwari" || manifest.ShortName != "Niwari" || manifest.StartURL != "/niwari/home" ||
		manifest.Scope != "/" || manifest.Display != "standalone" ||
		manifest.BackgroundColor != "#1A1A1E" || manifest.ThemeColor != "#1A1A1E" {
		t.Fatalf("manifest fields = %+v", manifest)
	}
	icons := map[string]bool{}
	for _, icon := range manifest.Icons {
		if icon.Type != "image/png" {
			t.Fatalf("icon type = %+v", icon)
		}
		icons[icon.Sizes+" "+icon.Purpose] = true
		resp, _ := doRequest(t, anon, http.MethodGet, e.server.URL+icon.Src, nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("icon %s status=%d", icon.Src, resp.StatusCode)
		}
	}
	for _, want := range []string{"192x192 any", "512x512 any", "512x512 maskable"} {
		if !icons[want] {
			t.Errorf("manifest missing icon %q: %+v", want, manifest.Icons)
		}
	}

	// Login and authenticated pages link the manifest.
	_, loginPage := doRequest(t, anon, http.MethodGet, e.server.URL+"/niwari/login", nil)
	if !strings.Contains(loginPage, `<link rel="manifest" href="/niwari/manifest.json">`) ||
		!strings.Contains(loginPage, `<img class="brand-mark" src="/niwari/static/niwari-icon-192.png"`) {
		t.Fatalf("login page does not use the manifest and icon: %s", loginPage)
	}
	admin := login(t, e, "admin", e.password)
	_, home := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(home, `<link rel="manifest" href="/niwari/manifest.json">`) ||
		!strings.Contains(home, `<img class="brand-mark" src="/niwari/static/niwari-icon-192.png"`) {
		t.Fatalf("home page does not use the manifest and icon: %s", home)
	}
}

func TestHomeEnvIsOwnerScoped(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	aliceID, alicePassword := makeMember(t, e, "alice")
	bobID, bobPassword := makeMember(t, e, "bob")
	alice := login(t, e, "alice", alicePassword)
	bob := login(t, e, "bob", bobPassword)
	admin := login(t, e, "admin", e.password)

	aliceCSRF := metaCSRF(t, alice, e.server.URL)
	resp, body := doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/env", url.Values{
		"key": {"ALICE_ONLY_KEY"}, "value": {"alice-only-value"}, "csrf": {aliceCSRF},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/home/env?flash=env.flash.saved" {
		t.Fatalf("alice env save status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	bobCSRF := metaCSRF(t, bob, e.server.URL)
	resp, _ = doRequest(t, bob, http.MethodPost, e.server.URL+"/niwari/home/env", url.Values{
		"key": {"BOB_ONLY_KEY"}, "value": {"bob-only-value"}, "csrf": {bobCSRF},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob env save status=%d", resp.StatusCode)
	}

	_, bobEnv := doRequest(t, bob, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	if strings.Contains(bobEnv, "ALICE_ONLY_KEY") || strings.Contains(bobEnv, "alice-only-value") {
		t.Fatalf("bob env page leaked alice's variable: %s", bobEnv)
	}
	_, aliceEnv := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	if strings.Contains(aliceEnv, "BOB_ONLY_KEY") || strings.Contains(aliceEnv, "bob-only-value") {
		t.Fatalf("alice env page leaked bob's variable: %s", aliceEnv)
	}
	_, adminEnv := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home/env", nil)
	if strings.Contains(adminEnv, "ALICE_ONLY_KEY") || strings.Contains(adminEnv, "BOB_ONLY_KEY") {
		t.Fatalf("admin home env page leaked another user's variable: %s", adminEnv)
	}

	// Another user cannot delete the owner's variable through the home delete.
	resp, _ = doRequest(t, alice, http.MethodPost, e.server.URL+"/niwari/home/env/BOB_ONLY_KEY/delete", url.Values{"csrf": {aliceCSRF}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-user env delete status=%d", resp.StatusCode)
	}
	if vars, err := e.db.ListUserEnvVars(context.Background(), bobID); err != nil || len(vars) != 1 || vars[0].Key != "BOB_ONLY_KEY" {
		t.Fatalf("bob env changed: %+v err=%v", vars, err)
	}
	if vars, err := e.db.ListUserEnvVars(context.Background(), aliceID); err != nil || len(vars) != 1 || vars[0].Key != "ALICE_ONLY_KEY" {
		t.Fatalf("alice env changed: %+v err=%v", vars, err)
	}
}

func TestHomeAndAdminDeployScope(t *testing.T) {
	fake := newFakeDeployer(t)
	e := newDeployTestEnv(t, fake)
	const memberPass = "member password test 123"
	aliceID := addTestUser(t, e, "example", auth.RoleMember, memberPass)
	bobID := addTestUser(t, e, "bob", auth.RoleMember, memberPass)
	alice := login(t, e, "example", memberPass)
	bob := login(t, e, "bob", memberPass)
	admin := login(t, e, "admin", e.password)

	aliceCSRF := metaCSRF(t, alice, e.server.URL)
	bobCSRF := metaCSRF(t, bob, e.server.URL)
	for _, tc := range []struct {
		client *http.Client
		csrf   string
		branch string
	}{
		{alice, aliceCSRF, "feature/alice"},
		{bob, bobCSRF, "feature/bob"},
	} {
		resp, body := doRequest(t, tc.client, http.MethodPost, e.server.URL+"/niwari/home/deploy/requests", url.Values{
			"csrf": {tc.csrf}, "service": {"niwari"}, "branch": {tc.branch},
		})
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/home/deploy?flash=request_created" {
			t.Fatalf("request create status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
		}
	}
	aliceReqs, err := e.db.ListDeployRequests(context.Background(), aliceID, 10)
	if err != nil || len(aliceReqs) != 1 {
		t.Fatalf("alice requests = %+v err=%v", aliceReqs, err)
	}
	bobReqs, err := e.db.ListDeployRequests(context.Background(), bobID, 10)
	if err != nil || len(bobReqs) != 1 {
		t.Fatalf("bob requests = %+v err=%v", bobReqs, err)
	}
	aliceReq, bobReq := aliceReqs[0], bobReqs[0]

	// Home deploy screens only list the caller's own requests and own forms.
	resp, alicePage := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(alicePage, "feature/alice") {
		t.Fatalf("alice home deploy status=%d body=%s", resp.StatusCode, alicePage)
	}
	if strings.Contains(alicePage, "feature/bob") || strings.Contains(alicePage, "bob") {
		t.Fatalf("alice home deploy leaked bob's request: %s", alicePage)
	}
	if !strings.Contains(alicePage, `action="/niwari/home/deploy/requests"`) ||
		strings.Contains(alicePage, `action="/niwari/admin/deploy"`) ||
		strings.Contains(alicePage, `action="/niwari/admin/deploy/rollback"`) ||
		strings.Contains(alicePage, `href="/niwari/admin"`) {
		t.Fatalf("alice home deploy renders admin controls/links: %s", alicePage)
	}
	if !strings.Contains(alicePage, `class="bottom-link active" href="/niwari/home/deploy" aria-current="page"`) {
		t.Fatalf("home deploy nav is not marked active: %s", alicePage)
	}

	_, bobPage := doRequest(t, bob, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if !strings.Contains(bobPage, "feature/bob") || strings.Contains(bobPage, "feature/alice") {
		t.Fatalf("bob home deploy scope wrong: %s", bobPage)
	}
	_, adminHome := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if strings.Contains(adminHome, "feature/alice") || strings.Contains(adminHome, "feature/bob") {
		t.Fatalf("admin home deploy is not owner-scoped: %s", adminHome)
	}

	// The admin deploy screen lists all requesters and admin controls.
	resp, adminDeploy := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/deploy", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(adminDeploy, aliceReq.ID) || !strings.Contains(adminDeploy, bobReq.ID) {
		t.Fatalf("admin deploy status=%d body=%s", resp.StatusCode, adminDeploy)
	}
	if !strings.Contains(adminDeploy, `action="/niwari/admin/deploy"`) ||
		!strings.Contains(adminDeploy, `action="/niwari/admin/deploy/rollback"`) ||
		strings.Contains(adminDeploy, `action="/niwari/home/deploy/requests"`) {
		t.Fatalf("admin deploy controls wrong: %s", adminDeploy)
	}
	_, adminConsole := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin", nil)
	for _, want := range []string{`href="/niwari/admin/approvals"`, `href="/niwari/admin/deploy"`} {
		if !strings.Contains(adminConsole, want) {
			t.Fatalf("admin navigation missing %q: %s", want, adminConsole)
		}
	}

	// Members are forbidden from every admin deploy screen and action.
	adminOnly := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/niwari/admin/deploy"},
		{http.MethodGet, "/niwari/admin/deploy/jobs/job_any"},
		{http.MethodPost, "/niwari/admin/deploy"},
		{http.MethodPost, "/niwari/admin/deploy/rollback"},
		{http.MethodPost, "/niwari/admin/deploy/requests/" + bobReq.ID + "/approve"},
		{http.MethodPost, "/niwari/admin/deploy/requests/" + bobReq.ID + "/reject"},
	}
	for _, tc := range adminOnly {
		resp, body := doRequest(t, alice, tc.method, e.server.URL+tc.path, url.Values{"csrf": {aliceCSRF}})
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("member %s %s status=%d body=%s", tc.method, tc.path, resp.StatusCode, body)
		}
	}
	if len(fake.snapshotCalls()) != 0 {
		t.Fatalf("unpermitted deploy actions reached deployer: %+v", fake.snapshotCalls())
	}

	// Admin approves Alice's request through the admin route.
	adminCSRF := csrfFrom(t, adminDeploy)
	resp, _ = doRequest(t, admin, http.MethodPost, e.server.URL+"/niwari/admin/deploy/requests/"+aliceReq.ID+"/approve", url.Values{"csrf": {adminCSRF}})
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/niwari/admin/deploy/jobs/") {
		t.Fatalf("admin approve status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	updated, err := e.db.GetDeployRequest(context.Background(), aliceReq.ID)
	if err != nil || updated.JobID == "" {
		t.Fatalf("approved request = %+v err=%v", updated, err)
	}
	jobID := updated.JobID

	// Alice sees her own job link and job detail on the home routes.
	_, alicePage = doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if !strings.Contains(alicePage, "/niwari/home/deploy/jobs/"+jobID) {
		t.Fatalf("alice home deploy missing own job link: %s", alicePage)
	}
	resp, jobPage := doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/home/deploy/jobs/"+jobID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(jobPage, jobID) || !strings.Contains(jobPage, "build-ok") || !strings.Contains(jobPage, `class="data-table job-detail-table"`) {
		t.Fatalf("alice home job status=%d body=%s", resp.StatusCode, jobPage)
	}
	if !strings.Contains(jobPage, `href="/niwari/home/deploy"`) ||
		strings.Contains(jobPage, `action="/niwari/admin/deploy"`) ||
		strings.Contains(jobPage, `action="/niwari/admin/deploy/rollback"`) {
		t.Fatalf("alice home job page rendered admin controls or wrong back link: %s", jobPage)
	}

	// Bob and the admin (on the owner-scoped home route) cannot read Alice's job.
	for label, client := range map[string]*http.Client{"bob": bob, "admin": admin} {
		resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home/deploy/jobs/"+jobID, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s home job detail status=%d body=%s", label, resp.StatusCode, body)
		}
		if strings.Contains(body, "build-ok") {
			t.Errorf("%s home job detail leaked logs", label)
		}
	}
	resp, _ = doRequest(t, bob, http.MethodGet, e.server.URL+"/niwari/home/deploy/jobs/job_missing", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing home job status=%d", resp.StatusCode)
	}

	// Admin job detail and global list work under /niwari/admin; members cannot.
	resp, adminJob := doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/admin/deploy/jobs/"+jobID, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(adminJob, "build-ok") || !strings.Contains(adminJob, `class="data-table job-detail-table"`) {
		t.Fatalf("admin job detail status=%d body=%s", resp.StatusCode, adminJob)
	}
	if !strings.Contains(adminJob, `class="button ghost" href="/niwari/admin/deploy"`) ||
		strings.Contains(adminJob, `class="button ghost" href="/niwari/home/deploy"`) ||
		strings.Contains(adminJob, `action="/niwari/home/deploy/requests"`) {
		t.Fatalf("admin job detail uses wrong navigation: %s", adminJob)
	}
	_, adminHome = doRequest(t, admin, http.MethodGet, e.server.URL+"/niwari/home/deploy", nil)
	if strings.Contains(adminHome, jobID) || strings.Contains(adminHome, "feature/alice") {
		t.Fatalf("admin home deploy leaked global job/request: %s", adminHome)
	}
	resp, _ = doRequest(t, alice, http.MethodGet, e.server.URL+"/niwari/admin/deploy/jobs/"+jobID, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member admin job detail status=%d", resp.StatusCode)
	}
}

func TestControlPanelAdminLinkForScopedAdminPermissions(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	role := makeRole(t, e, "secret-approver", perms.SecretAdmin)
	memberID, password := makeMember(t, e, "alice")
	setAccess(t, e, memberID, auth.RoleMember, []string{role.ID}, nil)
	client := login(t, e, "alice", password)
	_, body := getHTML(t, client, e.server.URL+"/")
	if !strings.Contains(body, `data-niwari-panel`) || !strings.Contains(body, `href="/niwari/admin"`) {
		t.Fatalf("panel missing admin link for secret.admin user: %s", body)
	}
	_, home := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if !strings.Contains(home, `href="/niwari/admin"`) {
		t.Fatalf("navigation missing admin link for secret.admin user: %s", home)
	}
	// The admin approvals screen opens for this scoped admin.
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/approvals", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("secret.admin approvals screen status=%d", resp.StatusCode)
	}
}
