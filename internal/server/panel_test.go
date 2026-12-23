package server

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/ids"
	"github.com/mijime-slops/niwari/internal/store"
)

// htmlBackend returns a small HTML document for every request and records the
// Accept-Encoding the proxy asked for.
func htmlBackend(seenEncoding *string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if seenEncoding != nil {
			*seenEncoding = r.Header.Get("Accept-Encoding")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><body><div id=root>app</div></body></html>")
	}
}

func getHTML(t *testing.T, client *http.Client, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/html")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestControlPanelInjection(t *testing.T) {
	var encoding string
	e := newTestEnv(t, htmlBackend(&encoding))
	client := login(t, e, "admin", e.password)
	resp, body := getHTML(t, client, e.server.URL+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if encoding != "identity" {
		t.Fatalf("upstream accept-encoding = %q", encoding)
	}
	if !strings.Contains(body, `data-niwari-panel`) || !strings.Contains(body, `name="csrf"`) {
		t.Fatalf("panel not injected: %s", body)
	}
	if !strings.Contains(body, `src="/niwari/static/panel.js"`) {
		t.Fatalf("panel script not injected: %s", body)
	}
	if !strings.Contains(body, `src="/niwari/static/niwari-icon-192.png"`) {
		t.Fatalf("panel icon not injected: %s", body)
	}
	if strings.Contains(body, `M12 21v-8`) {
		t.Fatalf("panel still uses the old garden icon: %s", body)
	}
	if !strings.Contains(body, `href="/niwari/admin"`) {
		t.Fatalf("admin link missing: %s", body)
	}
	if strings.Index(body, `data-niwari-panel`) > strings.Index(body, "</body>") {
		t.Fatal("panel was not inserted before </body>")
	}
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("content-length=%d body=%d", resp.ContentLength, len(body))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestControlPanelHidesAdminLinkForMembers(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(context.Background(), store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	client := login(t, e, "example", "example password 123")
	_, body := getHTML(t, client, e.server.URL+"/")
	if !strings.Contains(body, `data-niwari-panel`) {
		t.Fatalf("member did not get a panel: %s", body)
	}
	if strings.Contains(body, `href="/niwari/admin"`) {
		t.Fatalf("member panel exposes the admin link: %s", body)
	}
}

func TestControlPanelScriptIsServed(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	resp, body := doRequest(t, e.client(t), http.MethodGet, e.server.URL+"/niwari/static/panel.js", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("content-type = %q", ct)
	}
	if !strings.Contains(body, "niwari-panel-position") || !strings.Contains(body, "pointerdown") {
		t.Fatalf("unexpected panel script: %s", body)
	}
}

func TestControlPanelCanBeDisabled(t *testing.T) {
	e := newTestEnvWith(t, htmlBackend(nil), func(cfg *config.Config) { cfg.ControlPanel = false })
	client := login(t, e, "admin", e.password)
	_, body := getHTML(t, client, e.server.URL+"/")
	if strings.Contains(body, "data-niwari-panel") {
		t.Fatalf("disabled panel was injected: %s", body)
	}
}

func TestControlPanelOnlyOnHTMLNavigations(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	client := login(t, e, "admin", e.password)
	req, _ := http.NewRequest(http.MethodGet, e.server.URL+"/", nil)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "data-niwari-panel") {
		t.Fatalf("panel injected into a non-navigation request: %s", body)
	}
}

func TestControlPanelShowsViewAsTarget(t *testing.T) {
	e := newTestEnv(t, htmlBackend(nil))
	ctx := context.Background()
	client := login(t, e, "admin", e.password)

	hash, _ := auth.HashPassword("example password 123")
	memberID, _ := ids.New("usr")
	_, _ = e.db.CreateUser(ctx, store.User{ID: memberID, Username: "example", PasswordHash: hash, Role: auth.RoleMember, Status: auth.StatusActive})
	service, err := e.db.GetServiceByName(ctx, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := e.cipher.Encrypt("example-container-password")
	instanceID, _ := ids.New("ins")
	instance, err := e.db.CreateInstance(ctx, store.Instance{
		ID: instanceID, UserID: memberID, ServiceID: service.ID,
		ContainerName: "niwari-opencode-example", VolumeName: "niwari-opencode-example-data",
		NetworkName: "niwari-opencode-example-net", BackendPasswordEnc: enc, State: "stopped",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, adminPage := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/admin/users", nil)
	csrf := csrfFrom(t, adminPage)
	resp, _ := doRequest(t, client, http.MethodPost, e.server.URL+"/niwari/admin/instances/"+instance.ID+"/access", url.Values{"csrf": {csrf}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("access status = %d", resp.StatusCode)
	}
	_, body := getHTML(t, client, e.server.URL+"/")
	if !strings.Contains(body, "example を終了") || !strings.Contains(body, `/niwari/admin/access/exit`) {
		t.Fatalf("view-as notice missing: %s", body)
	}
}
