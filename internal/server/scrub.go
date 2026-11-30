package server

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/manager"
)

// scrubBodyLimit caps how much of a JSON response the gateway buffers while
// looking for injected secrets. Larger bodies stream through untouched.
const scrubBodyLimit = 1 << 20 // 1 MiB

// minImplicitSecretLen guards the implicit scrub set (backend passwords, the
// LLM gateway key) from replacing short strings that could legitimately be
// part of a response. Services that want shorter values covered declare them
// via secret_env, which has no length floor.
const minImplicitSecretLen = 8

// responseSecrets lists the secret values the gateway itself handed to the
// backend for this request: the instance's injected backend password, the LLM
// gateway API key (OTARI_API_KEY / NIWARI_LLM_API_KEY) and any env values the
// service declared through secret_env. A backend that echoes one of them back
// (OpenCode's /api/config resolves {env:...} and returns the literal key) must
// not be able to reach the client's browser. Passwords also travel base64
// encoded inside Authorization headers, so those spellings are covered too.
func (s *Server) responseSecrets(def config.ServiceDef, lease *manager.Lease) []string {
	secrets := make([]string, 0, 8+2*len(def.SecretEnv))
	if lease != nil && len(lease.Password) >= minImplicitSecretLen {
		secrets = append(secrets, secretSpellings(lease.Password)...)
	}
	if lease != nil && len(lease.LLMAPIKey) >= minImplicitSecretLen {
		secrets = append(secrets, lease.LLMAPIKey)
	}
	if len(s.cfg.LLMAPIKey) >= minImplicitSecretLen {
		secrets = append(secrets, s.cfg.LLMAPIKey)
	}
	for _, name := range def.SecretEnv {
		if value := def.Env[name]; value != "" {
			secrets = append(secrets, value)
		}
	}
	return secrets
}

// secretSpellings returns a secret together with its base64 forms, the shape
// it takes inside an Authorization header.
func secretSpellings(secret string) []string {
	spellings := []string{secret}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		encoded := encoding.EncodeToString([]byte(secret))
		if encoded != secret && !slices.Contains(spellings, encoded) {
			spellings = append(spellings, encoded)
		}
	}
	return spellings
}

// scrubSecrets replaces the given secrets with "***" in buffered JSON
// responses. Anything that must not be buffered passes through untouched:
// streaming bodies (SSE, WebSockets have no JSON content type), compressed
// bodies and bodies larger than scrubBodyLimit.
func scrubSecrets(resp *http.Response, secrets []string) {
	if len(secrets) == 0 || resp.Body == nil || resp.StatusCode == http.StatusSwitchingProtocols {
		return
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "json") {
		return
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return
	}
	original := resp.Body
	body, err := io.ReadAll(io.LimitReader(original, scrubBodyLimit+1))
	if err != nil || len(body) > scrubBodyLimit {
		// Either the stream broke mid-read or the body is too large to
		// buffer; hand back what was read plus the unread remainder.
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(body), original), original}
		return
	}
	scrubbed := body
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(scrubbed, []byte(secret)) {
			scrubbed = bytes.ReplaceAll(scrubbed, []byte(secret), []byte("***"))
		}
	}
	resp.Body = readCloser{bytes.NewReader(scrubbed), original}
	if !bytes.Equal(scrubbed, body) {
		resp.ContentLength = int64(len(scrubbed))
		resp.Header.Set("Content-Length", strconv.Itoa(len(scrubbed)))
	}
}

// readCloser pairs a replaced reader with the original body's Close, so the
// transport still sees its connection released exactly once.
type readCloser struct {
	io.Reader
	io.Closer
}
