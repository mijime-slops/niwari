package server

import (
	"bytes"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/mijime-slops/niwari/internal/perms"
	"github.com/mijime-slops/niwari/internal/store"
)

// controlPanelBodyLimit caps how much HTML the gateway buffers to inject the
// panel. Larger pages pass through untouched.
const controlPanelBodyLimit = 4 << 20 // 4 MiB

type controlPanelData struct {
	CSRF   template.HTML
	Admin  bool
	ViewAs string
	Lang   string
}

// T translates a key in the panel's language, matching viewData.T.
func (d controlPanelData) T(key string) string {
	return translate(d.Lang, key)
}

// TF is T with fmt.Sprintf arguments.
func (d controlPanelData) TF(key string, args ...any) string {
	return translate(d.Lang, key, args...)
}

// controlPanelTemplate is injected before </body> in every proxied HTML
// navigation. It is self-contained (no scripts, no external assets) so it
// works under the services' own CSP; forms use the session's CSRF token.
var controlPanelTemplate = template.Must(template.New("control-panel").Parse(`
<style>
.niwari-panel{position:fixed;top:10px;left:50%;transform:translateX(-50%);z-index:2147483647;margin:0;font:12px/1.25 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2937}
.niwari-panel>summary{list-style:none;display:flex;align-items:center;justify-content:center;width:34px;height:34px;padding:0;border:1px solid #d0d5dd;border-radius:999px;background:#fff;color:#15803d;box-shadow:0 6px 20px rgba(15,23,42,.18);cursor:grab;touch-action:none}
.niwari-panel>summary::-webkit-details-marker{display:none}
.niwari-panel[open]>summary{background:#f0fdf4}
.niwari-menu{position:absolute;top:calc(100% + 6px);left:50%;transform:translateX(-50%);display:flex;flex-direction:column;gap:4px;min-width:170px;padding:5px;background:#fff;border:1px solid #d0d5dd;border-radius:10px;box-shadow:0 10px 30px rgba(15,23,42,.2);white-space:nowrap}
.niwari-menu form{display:flex;margin:0}
.niwari-menu a,.niwari-menu button{display:block;width:100%;box-sizing:border-box;margin:0;padding:7px 11px;border:0;border-radius:7px;background:none;color:inherit;font:inherit;text-align:left;text-decoration:none;cursor:pointer}
.niwari-menu a:hover,.niwari-menu button:hover{background:#f2f4f7}
.niwari-menu .niwari-end{color:#b42318}
@media (prefers-color-scheme:dark){
.niwari-panel{color:#e4e7ec}
.niwari-panel>summary{background:#1d2939;border-color:#344054;color:#86efac;box-shadow:0 6px 20px rgba(0,0,0,.5)}
.niwari-panel[open]>summary{background:#344054}
.niwari-menu{background:#1d2939;border-color:#344054;box-shadow:0 10px 30px rgba(0,0,0,.5)}
.niwari-menu a:hover,.niwari-menu button:hover{background:#344054}
.niwari-menu .niwari-end{color:#fda29b}
}
</style>
<details class="niwari-panel" data-niwari-panel>
<summary aria-label="Niwari"><svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 21v-8"/><path d="M12 13c0-3.31-2.69-6-6-6 0 3.31 2.69 6 6 6Z"/><path d="M12 11c0-3.86 3.14-7 7-7 0 3.86-3.14 7-7 7Z"/></svg></summary>
<div class="niwari-menu">
<a href="/niwari/home">{{.T "panel.home"}}</a>
{{if .Admin}}<a href="/niwari/admin">{{.T "panel.admin"}}</a>{{end}}
{{if .ViewAs}}<form method="post" action="/niwari/admin/access/exit">{{.CSRF}}<button type="submit" class="niwari-end">{{.TF "panel.exit_viewas" .ViewAs}}</button></form>{{end}}
<form method="post" action="/niwari/logout">{{.CSRF}}<button type="submit">{{.T "panel.logout"}}</button></form>
</div>
</details>
<script src="/niwari/static/panel.js" defer></script>`))

// controlPanel renders the panel for one session. Admin-only entries and the
// view-as notice depend on the session, but every user gets the panel.
func (s *Server) controlPanel(session *store.Session, lang string) []byte {
	data := controlPanelData{
		CSRF:  csrfField(session.CSRFToken),
		Admin: sessionCanAny(session, perms.UserRead, perms.RoleManage, perms.LogsView),
		Lang:  lang,
	}
	if session.ViewAsUser != nil {
		data.ViewAs = session.ViewAsUser.Username
	}
	var buf bytes.Buffer
	if err := controlPanelTemplate.Execute(&buf, data); err != nil {
		s.log.Error("render control panel", "error", err)
		return nil
	}
	return buf.Bytes()
}

// injectControlPanel inserts the panel before </body> of an HTML response.
// Only small, uncompressed 200 responses are buffered; anything else streams
// through untouched so the proxy never corrupts a body.
func injectControlPanel(resp *http.Response, panel []byte) {
	if len(panel) == 0 || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "text/html") {
		return
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return
	}
	original := resp.Body
	body, err := io.ReadAll(io.LimitReader(original, controlPanelBodyLimit+1))
	if err != nil || len(body) > controlPanelBodyLimit {
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(body), original), original}
		return
	}
	out := insertBeforeBodyEnd(body, panel)
	resp.Body = readCloser{bytes.NewReader(out), original}
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("ETag")
	resp.Header.Del("Content-MD5")
	// The panel embeds the session's CSRF token, so the page must not be
	// stored by shared caches.
	resp.Header.Set("Cache-Control", "no-store")
}

// insertBeforeBodyEnd puts the panel right before the last </body>, or at the
// end when the document has none.
func insertBeforeBodyEnd(body, panel []byte) []byte {
	idx := bytes.LastIndex(bytes.ToLower(body), []byte("</body>"))
	out := make([]byte, 0, len(body)+len(panel))
	if idx < 0 {
		out = append(out, body...)
		return append(out, panel...)
	}
	out = append(out, body[:idx]...)
	out = append(out, panel...)
	return append(out, body[idx:]...)
}
