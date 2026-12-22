package secretproxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseConfigRejectsInvalidInjectFormats(t *testing.T) {
	base := `
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "git.example.test"
paths = ["/repo/*"]
methods = ["GET"]
`
	cases := map[string]string{
		"template parse error":    base + "inject = { format = \"Bearer {{ .Secret\" }\n",
		"unknown function":        base + "inject = { format = \"Bearer {{ env \\\"HOME\\\" .Secret }}\" }\n",
		"no .Secret reference":    base + "inject = { format = \"Bearer {{ \\\"static\\\" }}\" }\n",
		"literal text only":       base + "inject = { format = \"Bearer .Secret\" }\n",
		"quoted .Secret is text":  base + "inject = { format = \"Bearer {{ \\\"{{ .Secret }}\\\" }}\" }\n",
		"format contains newline": base + "inject = { format = \"Bearer {{ .Secret }}\\n\" }\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(raw)); err == nil {
				t.Fatalf("ParseConfig accepted invalid inject format:\n%s", raw)
			}
		})
	}
}

func TestInjectFormatTemplates(t *testing.T) {
	const secret = "fixture-token-value-123"
	cases := []struct {
		name   string
		format string
		want   string
	}{
		{
			name:   "legacy placeholder",
			format: "Bearer {secret}",
			want:   "Bearer " + secret,
		},
		{
			name:   "plain template",
			format: "Bearer {{ .Secret }}",
			want:   "Bearer " + secret,
		},
		{
			name:   "basic username and secret",
			format: `Basic {{ basic "x-access-token" .Secret }}`,
			want:   "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+secret)),
		},
		{
			name:   "b64 helper",
			format: `Bearer {{ b64 .Secret }}`,
			want:   "Bearer " + base64.StdEncoding.EncodeToString([]byte(secret)),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(fmt.Sprintf(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "git.example.test"
paths = ["/repo/*"]
methods = ["GET"]
inject = { header = "Authorization", format = %q }
`, tc.format)))
			if err != nil {
				t.Fatal(err)
			}
			got, err := cfg.Routes[0].Inject.Render(secret)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("Render = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInjectRenderRejectsControlCharacters(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
[[secrets]]
name = "tok"
[[routes]]
secret = "tok"
host = "git.example.test"
paths = ["/repo/*"]
methods = ["GET"]
inject = { format = "Bearer {{ .Secret }}" }
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"LF", "fixture\nvalue"},
		{"CR", "fixture\rvalue"},
		{"NUL", "fixture\x00value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.Routes[0].Inject.Render(tc.value); err == nil {
				t.Fatalf("Render accepted control character: %q", got)
			}
		})
	}
}

func TestProxyInjectsTemplateFormats(t *testing.T) {
	const secret = "fixture-token-value-123"
	cases := []struct {
		name   string
		format string
		want   string
	}{
		{
			name:   "basic",
			format: `Basic {{ basic "x-access-token" .Secret }}`,
			want:   "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+secret)),
		},
		{
			name:   "b64",
			format: `Bearer {{ b64 .Secret }}`,
			want:   "Bearer " + base64.StdEncoding.EncodeToString([]byte(secret)),
		},
		{
			name:   "legacy",
			format: "Bearer {secret}",
			want:   "Bearer " + secret,
		},
		{
			name:   "plain template",
			format: "Bearer {{ .Secret }}",
			want:   "Bearer " + secret,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamHost string
			f, _, rec := newFixture(t, func(host string) string {
				upstreamHost = host
				return fmt.Sprintf(`
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
inject = { header = "Authorization", format = %q }
approval = "none"
`, host, tc.format)
			})
			alice := f.users["alice"]
			f.putSecret(alice, "api_token", secret)
			client := f.client(alice, 5*time.Second)
			status, body := getStatus(t, client, "https://"+upstreamHost+"/v1/test")
			if status != http.StatusOK || body != "upstream-ok" {
				t.Fatalf("response = %d %q", status, body)
			}
			calls, header, _, _ := rec.snapshot()
			if calls != 1 || header.Get("Authorization") != tc.want {
				t.Fatalf("upstream calls=%d Authorization=%q, want %q", calls, header.Get("Authorization"), tc.want)
			}
		})
	}
}

func TestProxyRejectsTemplateEvaluationErrorAndAuditsWithoutValue(t *testing.T) {
	const secret = "fixture-secret-value"
	var upstreamHost string
	f, _, rec := newFixture(t, func(host string) string {
		upstreamHost = host
		return fmt.Sprintf(`
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
inject = { header = "Authorization", format = %q }
approval = "none"
`, host, `Bearer {{ basic "user" .Secret .Secret }}`)
	})
	alice := f.users["alice"]
	f.putSecret(alice, "api_token", secret)
	client := f.client(alice, 5*time.Second)

	status, body := getStatus(t, client, "https://"+upstreamHost+"/v1/test")
	if status != http.StatusForbidden || !strings.Contains(body, "denied") {
		t.Fatalf("evaluation-error response = %d %q", status, body)
	}
	if rec.count() != 0 {
		t.Fatal("request with template evaluation error reached upstream")
	}
	assertInjectFailureAudit(t, f, alice, upstreamHost, secret)
}

func TestProxyRejectsInjectResultControlCharactersAndAudits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"LF", "fixture-secret\nX-Injected: yes"},
		{"CR", "fixture-secret\rX-Injected: yes"},
		{"NUL", "fixture-secret\x00tail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamHost string
			f, _, rec := newFixture(t, func(host string) string {
				upstreamHost = host
				return fmt.Sprintf(`
[[secrets]]
name = "api_token"
[[routes]]
secret = "api_token"
host = %q
paths = ["/v1/*"]
methods = ["GET"]
inject = { header = "Authorization", format = "Bearer {{ .Secret }}" }
approval = "none"
`, host)
			})
			alice := f.users["alice"]
			// Seed directly to simulate a value that bypassed UI validation;
			// the proxy must still reject the rendered result.
			f.putSecret(alice, "api_token", tc.value)
			client := f.client(alice, 5*time.Second)

			status, body := getStatus(t, client, "https://"+upstreamHost+"/v1/test")
			if status != http.StatusForbidden || !strings.Contains(body, "denied") {
				t.Fatalf("control-character response = %d %q", status, body)
			}
			if rec.count() != 0 {
				t.Fatal("request with control characters in header reached upstream")
			}
			assertInjectFailureAudit(t, f, alice, upstreamHost, tc.value)
		})
	}
}

func assertInjectFailureAudit(t *testing.T, f *proxyFixture, userID, upstreamHost, secret string) {
	t.Helper()
	logs, err := f.db.ListAccess(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range logs {
		for _, forbidden := range []string{secret, "Bearer", "Authorization", "X-Injected"} {
			if strings.Contains(entry.Detail, forbidden) {
				t.Fatalf("audit detail leaked request data %q: %q", forbidden, entry.Detail)
			}
		}
		if entry.Action == "secret_request" && entry.UserID == userID && entry.Target == upstreamHost &&
			strings.Contains(entry.Detail, "secret=api_token") &&
			strings.Contains(entry.Detail, "status=403") &&
			strings.Contains(entry.Detail, "reason=inject_failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing inject_failed audit row: %+v", logs)
	}
}
