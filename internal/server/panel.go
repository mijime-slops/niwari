package server

import (
	"bytes"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/mijime-slops/niwari/internal/auth"
	"github.com/mijime-slops/niwari/internal/store"
)

// controlPanelBodyLimit caps how much HTML the gateway buffers to inject the
// panel. Larger pages pass through untouched.
const controlPanelBodyLimit = 4 << 20 // 4 MiB

type controlPanelData struct {
	CSRF   template.HTML
	Admin  bool
	ViewAs string
}

// controlPanelTemplate is injected before </body> in every proxied HTML
// navigation. It is self-contained (no scripts, no external assets) so it
// works under the services' own CSP; forms use the session's CSRF token.
var controlPanelTemplate = template.Must(template.New("control-panel").Parse(`
<style>
.niwari-panel{position:fixed;right:16px;bottom:16px;z-index:2147483647;margin:0;font:13px/1.45 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2937;background:#fff;border:1px solid #d0d5dd;border-radius:10px;box-shadow:0 10px 30px rgba(15,23,42,.22);overflow:hidden}
.niwari-panel>summary{list-style:none;cursor:pointer;padding:8px 14px;font-weight:600;user-select:none}
.niwari-panel>summary::-webkit-details-marker{display:none}
.niwari-panel>summary::before{content:"\2261";margin-right:8px}
.niwari-panel[open]>summary{border-bottom:1px solid #e5e7eb}
.niwari-panel-menu{display:flex;flex-direction:column;min-width:190px;padding:6px}
.niwari-panel-menu a,.niwari-panel-menu button{display:block;width:100%;box-sizing:border-box;padding:8px 10px;border:0;border-radius:6px;background:none;color:inherit;font:inherit;text-align:left;text-decoration:none;cursor:pointer}
.niwari-panel-menu a:hover,.niwari-panel-menu button:hover{background:#f2f4f7}
.niwari-panel-menu form{margin:0}
.niwari-panel-note{padding:6px 10px;color:#667085;font-size:12px}
@media (prefers-color-scheme:dark){
.niwari-panel{color:#e4e7ec;background:#1d2939;border-color:#344054;box-shadow:0 10px 30px rgba(0,0,0,.5)}
.niwari-panel[open]>summary{border-bottom-color:#344054}
.niwari-panel-menu a:hover,.niwari-panel-menu button:hover{background:#344054}
.niwari-panel-note{color:#98a2b3}
}
</style>
<details class="niwari-panel" data-niwari-panel>
<summary>Niwari</summary>
<div class="niwari-panel-menu">
<a href="/niwari/home">サービス選択</a>
{{if .Admin}}<a href="/niwari/admin">管理画面</a>{{end}}
{{if .ViewAs}}<div class="niwari-panel-note">{{.ViewAs}} を表示中</div><form method="post" action="/niwari/admin/access/exit">{{.CSRF}}<button type="submit">表示を終了</button></form>{{end}}
<form method="post" action="/niwari/logout">{{.CSRF}}<button type="submit">ログアウト</button></form>
</div>
</details>`))

// controlPanel renders the panel for one session. Admin-only entries and the
// view-as notice depend on the session, but every user gets the panel.
func (s *Server) controlPanel(session *store.Session) []byte {
	data := controlPanelData{
		CSRF:  csrfField(session.CSRFToken),
		Admin: session.User.Role == auth.RoleAdmin,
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
