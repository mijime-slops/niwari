package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/store"
)

// transferMutation mirrors the JSON answer of PUT and DELETE.
type transferMutation struct {
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
}

// doTransfer performs one transfer request and returns the response with
// its raw body. csrf is attached when non-empty; query is appended as-is.
// body may be nil (no body) or any io.Reader.
func doTransfer(t *testing.T, client *http.Client, method, baseURL, path, query, csrf string, body io.Reader) (*http.Response, string) {
	t.Helper()
	target := baseURL + path
	if query != "" {
		target += "?" + query
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// opaqueReader hides its underlying reader from net/http's type switch, so
// the client cannot pre-compute a Content-Length and must stream chunked.
type opaqueReader struct{ r io.Reader }

func (o *opaqueReader) Read(p []byte) (int, error) { return o.r.Read(p) }

// transferCalls returns the runtime's recorded calls for asserting which
// operations actually reached the container layer.
func transferCalls(t *testing.T, e *testEnv) []string {
	t.Helper()
	e.runtime.mu.Lock()
	defer e.runtime.mu.Unlock()
	return append([]string(nil), e.runtime.calls...)
}

func transferAudit(t *testing.T, e *testEnv, action string) *store.AuditLog {
	t.Helper()
	for _, entry := range testAuditRows(t, e) {
		if entry.Action == action {
			entry := entry
			return &entry
		}
	}
	return nil
}

func transferAccess(t *testing.T, e *testEnv, action string) *store.AccessLog {
	t.Helper()
	logs, err := e.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range logs {
		if entry.Action == action {
			entry := entry
			return &entry
		}
	}
	return nil
}

func TestValidTransferName(t *testing.T) {
	for name, ok := range map[string]bool{
		"report.pdf":             true,
		"a b c.txt":              true,
		"これはOK.bin":              true,
		"it's-a-name.tar.gz":     true,
		"":                       false,
		".":                      false,
		"..":                     false,
		"a/b":                    false,
		"a\\b":                   false,
		"../etc/passwd":          false,
		"bad\nname":              false,
		"bad\tname":              false,
		"bad\x00name":            false,
		"bad\x7fname":            false,
		"\xff\xfe":               false, // invalid UTF-8
		strings.Repeat("x", 255): true,
		strings.Repeat("x", 256): false,
		strings.Repeat("世", 85):  true,  // 255 bytes at 3 bytes per rune
		strings.Repeat("世", 86):  false, // 258 bytes
	} {
		if got := validTransferName(name); got != ok {
			t.Errorf("validTransferName(%q) = %v, want %v", name, got, ok)
		}
	}
}

func uploadTransferFile(t *testing.T, client *http.Client, baseURL, name, csrf, instanceID string, content []byte) transferMutation {
	t.Helper()
	resp, raw := doTransfer(t, client, http.MethodPut, baseURL, "/niwari/transfer/"+name, "", csrf, bytes.NewReader(content))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upload status = %d body = %s", resp.StatusCode, raw)
	}
	var uploaded transferMutation
	if err := json.Unmarshal([]byte(raw), &uploaded); err != nil {
		t.Fatalf("decode upload response %s: %v", raw, err)
	}
	if uploaded.InstanceID != instanceID || uploaded.Name != name || uploaded.Size != int64(len(content)) {
		t.Fatalf("upload response = %+v", uploaded)
	}
	return uploaded
}

func assertRuntimeTransferFile(t *testing.T, e *testEnv, instance store.Instance, name string, want []byte) {
	t.Helper()
	// The write landed in the fixed container directory.
	e.runtime.mu.Lock()
	file, ok := e.runtime.files[instance.ContainerName]["/data/transfer/"+name]
	e.runtime.mu.Unlock()
	if !ok {
		t.Fatalf("no file recorded; calls = %v", transferCalls(t, e))
	}
	if string(file.data) != string(want) {
		t.Fatalf("stored content = %q", string(file.data))
	}
}

func downloadTransferFile(t *testing.T, client *http.Client, baseURL, name string, want []byte) {
	t.Helper()
	resp, body := doTransfer(t, client, http.MethodGet, baseURL, "/niwari/transfer/"+name, "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d body = %s", resp.StatusCode, body)
	}
	if body != string(want) {
		t.Fatalf("downloaded %d bytes, want %d", len(body), len(want))
	}
	if resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("content-type = %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(want)) {
		t.Fatalf("content-length = %q", resp.Header.Get("Content-Length"))
	}
}

func verifyTransferRoundTripLogs(t *testing.T, e *testEnv, userID, instanceID string, content []byte) {
	t.Helper()
	// Upload is an audit event; download is an access event. Both carry the
	// operation, name and size, never the bytes themselves.
	upload := transferAudit(t, e, "transfer_upload")
	download := transferAccess(t, e, "transfer_download")
	if upload == nil || download == nil {
		t.Fatalf("missing log rows: upload=%v download=%v", upload, download)
	}
	if transferAudit(t, e, "transfer_download") != nil {
		t.Fatal("transfer_download must not be written to the audit log")
	}
	if transferAccess(t, e, "transfer_upload") != nil {
		t.Fatal("transfer_upload must not be written to the access log")
	}
	for _, row := range []struct {
		userID, target, targetName, detail string
	}{
		{upload.UserID, upload.Target, upload.TargetName, upload.Detail},
		{download.UserID, download.Target, download.TargetName, download.Detail},
	} {
		if row.userID != userID || row.target != instanceID || row.targetName == "" {
			t.Fatalf("log row = %+v", row)
		}
		if !strings.Contains(row.detail, `name="report.bin"`) || !strings.Contains(row.detail, fmt.Sprintf("size=%d", len(content))) {
			t.Fatalf("log detail = %q", row.detail)
		}
		if strings.Contains(row.detail, string(content)) {
			t.Fatalf("log detail stored file content: %q", row.detail)
		}
	}
}

func TestTransferUploadDownloadRoundTrip(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	content := []byte("niwari transfer \x00\xff payload")
	uploadTransferFile(t, client, e.server.URL, "report.bin", csrf, instance.ID, content)
	assertRuntimeTransferFile(t, e, instance, "report.bin", content)
	downloadTransferFile(t, client, e.server.URL, "report.bin", content)
	verifyTransferRoundTripLogs(t, e, userID, instance.ID, content)
}

func TestTransferRequiresAuthentication(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	_, _, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")
	anonymous := e.client(t)

	for _, tc := range []struct {
		method, path string
		body         io.Reader
	}{
		{http.MethodPut, "/niwari/transfer/secret.bin", strings.NewReader("x")},
		{http.MethodGet, "/niwari/transfer/secret.bin", nil},
		{http.MethodDelete, "/niwari/transfer/secret.bin", nil},
		{http.MethodGet, "/niwari/transfer", nil},
	} {
		resp, _ := doTransfer(t, anonymous, tc.method, e.server.URL, tc.path, "", "", tc.body)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
			t.Fatalf("%s %s status = %d location = %q", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	for _, call := range transferCalls(t, e) {
		if strings.HasPrefix(call, "write:") || strings.HasPrefix(call, "read:") || strings.HasPrefix(call, "remove:") || strings.HasPrefix(call, "list:") {
			t.Fatalf("runtime touched for an anonymous request: %v", call)
		}
	}
	for _, action := range []string{"transfer_upload", "transfer_download", "transfer_list", "transfer_delete"} {
		if transferAudit(t, e, action) != nil || transferAccess(t, e, action) != nil {
			t.Fatalf("unexpected %s log entry", action)
		}
	}
}

func TestTransferRequiresCSRFForMutations(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	for _, csrfHeader := range []string{"", "wrong-token"} {
		resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/x.bin", "", csrfHeader, strings.NewReader("x"))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("upload with csrf %q status = %d body = %s", csrfHeader, resp.StatusCode, raw)
		}
		resp, _ = doTransfer(t, client, http.MethodDelete, e.server.URL, "/niwari/transfer/x.bin", "", csrfHeader, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("delete with csrf %q status = %d", csrfHeader, resp.StatusCode)
		}
	}
	// GETs are safe methods and stay usable with the cookie alone.
	resp, _ := doTransfer(t, client, http.MethodGet, e.server.URL, "/niwari/transfer", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list without csrf status = %d", resp.StatusCode)
	}
	// The rejected writes never reached the container, the accepted one did.
	resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/x.bin", "", csrf, strings.NewReader("x"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upload with csrf status = %d body = %s", resp.StatusCode, raw)
	}
	e.runtime.mu.Lock()
	_, written := e.runtime.files[instance.ContainerName]["/data/transfer/x.bin"]
	e.runtime.mu.Unlock()
	if !written {
		t.Fatal("accepted upload did not reach the container")
	}
	if transferAudit(t, e, "csrf_reject") == nil {
		t.Fatal("rejected mutations were not audited as csrf_reject")
	}
}

func TestTransferRejectsInvalidNames(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	for _, path := range []string{
		"/niwari/transfer/a%2Fb",             // encoded slash
		"/niwari/transfer/%2E%2E",            // encoded ..
		"/niwari/transfer/..%2Fetc%2Fpasswd", // encoded traversal
		"/niwari/transfer/%2e%2e%2fetc",      // mixed-case traversal
		"/niwari/transfer/bad%0Aname",        // control character
		"/niwari/transfer/bad%09name",        // control character
	} {
		resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, path, "", csrf, strings.NewReader("x"))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("PUT %s status = %d body = %s", path, resp.StatusCode, raw)
		}
		resp, _ = doTransfer(t, client, http.MethodGet, e.server.URL, path, "", "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d", path, resp.StatusCode)
		}
	}
	// Two literal segments never match the single-segment route; the request
	// falls through to the service proxy like any other unknown path, and
	// the transfer layer never sees it.
	_, body := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/a/b", "", csrf, strings.NewReader("x"))
	if strings.Contains(body, `"instance_id"`) {
		t.Fatalf("multi-segment PUT was answered by the transfer API: %s", body)
	}
	for _, call := range transferCalls(t, e) {
		if strings.HasPrefix(call, "write:") {
			t.Fatalf("runtime wrote for a rejected name: %v", call)
		}
	}
	e.runtime.mu.Lock()
	files := len(e.runtime.files)
	e.runtime.mu.Unlock()
	if files != 0 {
		t.Fatal("a rejected name created a container file")
	}
}

func TestTransferUploadTooLarge(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	// The cap is a package variable so this test can shrink it; restore
	// it before other tests run.
	original := transferMaxSize
	transferMaxSize = 64
	defer func() { transferMaxSize = original }()

	// A declared Content-Length above the cap is refused before the body
	// is read.
	resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/big.bin", "", csrf, strings.NewReader(strings.Repeat("x", int(transferMaxSize)+1)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized content-length status = %d body = %s", resp.StatusCode, raw)
	}

	// A chunked body that streams past the cap trips MaxBytesReader and is
	// answered with the same status.
	resp, raw = doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/big.bin", "", csrf, &opaqueReader{strings.NewReader(strings.Repeat("x", 256))})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized stream status = %d body = %s", resp.StatusCode, raw)
	}
	for _, call := range transferCalls(t, e) {
		if strings.HasPrefix(call, "write:") {
			t.Fatalf("oversized upload reached the container: %v", call)
		}
	}
}

func TestTransferOverwrite(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	if resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/data.bin", "", csrf, strings.NewReader("first")); resp.StatusCode != http.StatusOK {
		t.Fatalf("first upload status = %d body = %s", resp.StatusCode, raw)
	}
	if resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/data.bin", "", csrf, strings.NewReader("second")); resp.StatusCode != http.StatusOK {
		t.Fatalf("overwrite status = %d body = %s", resp.StatusCode, raw)
	}
	_, body := doTransfer(t, client, http.MethodGet, e.server.URL, "/niwari/transfer/data.bin", "", "", nil)
	if body != "second" {
		t.Fatalf("download after overwrite = %q", body)
	}
}

type transferListedFile struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	ModifiedAt int64  `json:"modified_at"`
}

type transferListedFiles struct {
	InstanceID string               `json:"instance_id"`
	Files      []transferListedFile `json:"files"`
}

func uploadTransferNamedFiles(t *testing.T, client *http.Client, baseURL, csrf string, names ...string) {
	t.Helper()
	for _, name := range names {
		if resp, raw := doTransfer(t, client, http.MethodPut, baseURL, "/niwari/transfer/"+name, "", csrf, strings.NewReader(name)); resp.StatusCode != http.StatusOK {
			t.Fatalf("upload %s status = %d body = %s", name, resp.StatusCode, raw)
		}
	}
}

func fetchTransferList(t *testing.T, client *http.Client, baseURL string) transferListedFiles {
	t.Helper()
	resp, raw := doTransfer(t, client, http.MethodGet, baseURL, "/niwari/transfer", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d body = %s", resp.StatusCode, raw)
	}
	var listed transferListedFiles
	if err := json.Unmarshal([]byte(raw), &listed); err != nil {
		t.Fatalf("decode list %s: %v", raw, err)
	}
	return listed
}

func verifyTransferListEntries(t *testing.T, listed transferListedFiles, instanceID string) {
	t.Helper()
	if listed.InstanceID != instanceID {
		t.Fatalf("list instance_id = %q", listed.InstanceID)
	}
	if len(listed.Files) != 2 {
		t.Fatalf("files = %+v", listed.Files)
	}
	if listed.Files[0].Name != "a.bin" || listed.Files[1].Name != "b.bin" {
		t.Fatalf("files are not sorted by name: %+v", listed.Files)
	}
	if listed.Files[0].Size != int64(len("a.bin")) || listed.Files[0].ModifiedAt <= 0 {
		t.Fatalf("file entry = %+v", listed.Files[0])
	}
}

func deleteTransferFileAndVerifyList(t *testing.T, client *http.Client, baseURL, csrf string) {
	t.Helper()
	if resp, raw := doTransfer(t, client, http.MethodDelete, baseURL, "/niwari/transfer/a.bin", "", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d body = %s", resp.StatusCode, raw)
	}
	_, raw := doTransfer(t, client, http.MethodGet, baseURL, "/niwari/transfer", "", "", nil)
	if !strings.Contains(raw, `"b.bin"`) || strings.Contains(raw, `"a.bin"`) {
		t.Fatalf("listing after delete = %s", raw)
	}
}

func verifyTransferListDeleteLogs(t *testing.T, e *testEnv) {
	t.Helper()
	if row := transferAccess(t, e, "transfer_list"); row == nil || !strings.Contains(row.Detail, "files=2") {
		t.Fatalf("transfer_list access row = %+v", row)
	}
	if transferAudit(t, e, "transfer_list") != nil {
		t.Fatal("transfer_list must not be written to the audit log")
	}
	if row := transferAudit(t, e, "transfer_delete"); row == nil || !strings.Contains(row.Detail, `name="a.bin"`) || !strings.Contains(row.Detail, fmt.Sprintf("size=%d", len("a.bin"))) {
		t.Fatalf("transfer_delete audit row = %+v", row)
	}
}

func TestTransferListAndDelete(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	uploadTransferNamedFiles(t, client, e.server.URL, csrf, "a.bin", "b.bin")
	listed := fetchTransferList(t, client, e.server.URL)
	verifyTransferListEntries(t, listed, instance.ID)
	deleteTransferFileAndVerifyList(t, client, e.server.URL, csrf)
	verifyTransferListDeleteLogs(t, e)
}

func TestTransferUploadMultipartBodyStaysIntact(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	// A multipart body is off-contract but must not be silently eaten by
	// the CSRF check: whatever bytes arrive are the file's contents.
	multipartBody := "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"probe\"\r\nContent-Type: application/octet-stream\r\n\r\npayload-bytes\r\n--X--\r\n"
	req, err := http.NewRequest(http.MethodPut, e.server.URL+"/niwari/transfer/form.bin", strings.NewReader(multipartBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary=X")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("multipart upload status = %d body = %s", resp.StatusCode, raw)
	}
	e.runtime.mu.Lock()
	data := string(e.runtime.files[instance.ContainerName]["/data/transfer/form.bin"].data)
	e.runtime.mu.Unlock()
	if data != multipartBody {
		t.Fatalf("stored multipart upload was consumed before streaming: %q", data)
	}
}

func TestTransferMissingFileIsNotFound(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	resp, raw := doTransfer(t, client, http.MethodGet, e.server.URL, "/niwari/transfer/ghost.bin", "", "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("download status = %d body = %s", resp.StatusCode, raw)
	}
	resp, raw = doTransfer(t, client, http.MethodDelete, e.server.URL, "/niwari/transfer/ghost.bin", "", csrf, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete status = %d body = %s", resp.StatusCode, raw)
	}
}

func TestTransferIsolatedBetweenUsers(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	alice, aliceCSRF, aliceID := shellTestUser(t, e, "alice", "alice password 123")
	aliceInstance := shellTestInstance(t, e, aliceID, "opencode", "running")
	bob, bobCSRF, bobID := shellTestUser(t, e, "bob", "bob password 123")
	bobInstance := shellTestInstance(t, e, bobID, "opencode", "running")

	if resp, raw := doTransfer(t, alice, http.MethodPut, e.server.URL, "/niwari/transfer/shared.bin", "", aliceCSRF, strings.NewReader("alice data")); resp.StatusCode != http.StatusOK {
		t.Fatalf("alice upload status = %d body = %s", resp.StatusCode, raw)
	}

	// The same name under bob's session resolves to bob's instance, which
	// never held the file.
	resp, raw := doTransfer(t, bob, http.MethodGet, e.server.URL, "/niwari/transfer/shared.bin", "", "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bob download status = %d body = %s", resp.StatusCode, raw)
	}
	// Naming alice's instance explicitly does not help bob: ownership is
	// resolved like the shell API, and another user's instance is simply
	// not found.
	resp, raw = doTransfer(t, bob, http.MethodPut, e.server.URL, "/niwari/transfer/shared.bin", "instance_id="+aliceInstance.ID, bobCSRF, strings.NewReader("bob data"))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bob upload to alice's instance status = %d body = %s", resp.StatusCode, raw)
	}
	// Alice's file is untouched and bob's instance received nothing.
	e.runtime.mu.Lock()
	aliceData := string(e.runtime.files[aliceInstance.ContainerName]["/data/transfer/shared.bin"].data)
	bobFiles := len(e.runtime.files[bobInstance.ContainerName])
	e.runtime.mu.Unlock()
	if aliceData != "alice data" {
		t.Fatalf("alice's file changed: %q", aliceData)
	}
	if bobFiles != 0 {
		t.Fatal("bob's instance received a file")
	}
}

func TestTransferInstanceSelection(t *testing.T) {
	// A third path-mounted service gives the user two instances that both
	// avoid the default root (opencode), which is the state where a
	// selector is genuinely required.
	e := newTestEnvWith(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(cfg *config.Config) {
		cfg.Services = append(cfg.Services, config.ServiceDef{
			Name: "mirror", Title: "Mirror", Image: "example/mirror:1", Port: 5002, Path: "/mirror/",
			Auth: config.ServiceAuthBasic, IdleTimeout: cfg.IdleTimeout,
			HealthMethod: "GET", HealthPath: "/api/info", HealthAuth: true, Enabled: true,
		})
	})
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	dsh := shellTestInstance(t, e, userID, "dsh", "running")
	mirror := shellTestInstance(t, e, userID, "mirror", "running")

	// Two instances and no selector: the request is ambiguous, exactly as
	// the shell API reports it.
	resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/x.bin", "", csrf, strings.NewReader("x"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ambiguous upload status = %d body = %s", resp.StatusCode, raw)
	}
	// The query parameter selects the instance.
	resp, raw = doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/x.bin", "instance_id="+mirror.ID, csrf, strings.NewReader("x"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("selected upload status = %d body = %s", resp.StatusCode, raw)
	}
	e.runtime.mu.Lock()
	_, inMirror := e.runtime.files[mirror.ContainerName]["/data/transfer/x.bin"]
	_, inDsh := e.runtime.files[dsh.ContainerName]["/data/transfer/x.bin"]
	e.runtime.mu.Unlock()
	if !inMirror || inDsh {
		t.Fatal("upload did not land in the selected instance")
	}
	// An unknown instance ID is a plain 404.
	resp, _ = doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/x.bin", "instance_id=ins_missing", csrf, strings.NewReader("x"))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown instance status = %d", resp.StatusCode)
	}
}

func TestTransferUploadRuntimeFailureIsBadGateway(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	e.runtime.mu.Lock()
	e.runtime.writeFn = func(context.Context, string, string, io.Reader) error {
		return io.ErrUnexpectedEOF
	}
	e.runtime.mu.Unlock()

	resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/broken.bin", "", csrf, strings.NewReader("x"))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d body = %s", resp.StatusCode, raw)
	}
}

func TestTransferListEmptyDirectory(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, _, userID := shellTestUser(t, e, "example", "member password 123")
	shellTestInstance(t, e, userID, "opencode", "running")

	resp, raw := doTransfer(t, client, http.MethodGet, e.server.URL, "/niwari/transfer", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d body = %s", resp.StatusCode, raw)
	}
	if !strings.Contains(raw, `"files":[]`) {
		t.Fatalf("empty listing = %s", raw)
	}
}

// A completed download must release the instance's active-connection slot,
// or later lifecycle operations would be wedged.
func TestTransferDownloadReleasesSlot(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "running")

	doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/one.bin", "", csrf, strings.NewReader("one"))
	resp, _ := doTransfer(t, client, http.MethodGet, e.server.URL, "/niwari/transfer/one.bin", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d", resp.StatusCode)
	}
	if err := e.manager.Stop(context.Background(), instance.ID); err != nil {
		t.Fatalf("stop after download failed (slot leaked?): %v", err)
	}
}

// A stopped instance is started on demand, the same cold start the shell
// API relies on.
func TestTransferColdStartsStoppedInstance(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, userID := shellTestUser(t, e, "example", "member password 123")
	instance := shellTestInstance(t, e, userID, "opencode", "stopped")

	resp, raw := doTransfer(t, client, http.MethodPut, e.server.URL, "/niwari/transfer/warm.bin", "", csrf, strings.NewReader("warm"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cold upload status = %d body = %s", resp.StatusCode, raw)
	}
	updated, err := e.db.GetInstance(context.Background(), instance.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.State != "running" {
		t.Fatalf("instance state after transfer = %q", updated.State)
	}
}

func TestTransferPageRequiresAuthentication(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	anonymous := e.client(t)
	resp, _ := doRequest(t, anonymous, http.MethodGet, e.server.URL+transferPagePath, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/niwari/login" {
		t.Fatalf("page status = %d location = %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestTransferPageRendersControlsAndCSRF(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, csrf, _ := shellTestUser(t, e, "example", "member password 123")

	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+transferPagePath, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page status = %d body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("content-type = %q", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
		t.Fatalf("Content-Security-Policy = %q", got)
	}
	match := metaCSRFPattern.FindStringSubmatch(body)
	if len(match) != 2 || match[1] != csrf {
		t.Fatalf("CSRF meta tag missing or wrong: %v", match)
	}
	for _, want := range []string{
		`id="transfer-drop"`,
		`type="file"`,
		`id="transfer-files"`,
		`id="transfer-delete-dialog"`,
		`/niwari/static/transfer.js`,
		`data-api="/niwari/transfer"`,
		`名前`,
		`サイズ`,
		`更新日時`,
		`アップロード`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("transfer page is missing %q: %s", want, body)
		}
	}
}

func TestTransferPageUsesSelectedLanguage(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, _, _ := shellTestUser(t, e, "example", "member password 123")
	resp, _ := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/lang?lang=en&next="+url.QueryEscape(transferPagePath), nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != transferPagePath {
		t.Fatalf("language switch status = %d location = %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, body := doRequest(t, client, http.MethodGet, e.server.URL+transferPagePath, nil)
	for _, want := range []string{"File transfer", "Upload", "Name", "Size", "Modified", "Delete file"} {
		if !strings.Contains(body, want) {
			t.Fatalf("English transfer page is missing %q: %s", want, body)
		}
	}
}

func TestTransferPageLinkedFromHome(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, _, _ := shellTestUser(t, e, "example", "member password 123")
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/home", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("home status = %d body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `href="/niwari/home/files"`) || !strings.Contains(body, "ファイル転送") {
		t.Fatalf("home page does not link to the transfer screen: %s", body)
	}
}

func TestTransferScriptIsServed(t *testing.T) {
	e := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	client, _, _ := shellTestUser(t, e, "example", "member password 123")
	resp, body := doRequest(t, client, http.MethodGet, e.server.URL+"/niwari/static/transfer.js", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("script status = %d body = %s", resp.StatusCode, body)
	}
	for _, want := range []string{`"/niwari/transfer"`, "X-CSRF-Token", "DELETE", "PUT"} {
		if !strings.Contains(body, want) {
			t.Fatalf("transfer.js is missing %q", want)
		}
	}
}

func TestTransferPageIsLanguageReturnTarget(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, transferPagePath+"?x=1", nil)
	if got := languageNextPath(req); got != transferPagePath+"?x=1" {
		t.Fatalf("languageNextPath = %q", got)
	}
}
