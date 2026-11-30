package server

import (
	"net/http"
	"testing"
)

func serverWithTrusted(t *testing.T, list []string) *Server {
	t.Helper()
	prefixes, err := parseTrustedProxies(list)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{trustedProxies: prefixes}
}

func clientIPRequest(remoteAddr, forwardedFor string) *http.Request {
	r := &http.Request{RemoteAddr: remoteAddr, Header: http.Header{}}
	if forwardedFor != "" {
		r.Header.Set("X-Forwarded-For", forwardedFor)
	}
	return r
}

func TestClientIP(t *testing.T) {
	loopbackOnly := serverWithTrusted(t, nil)
	withLAN := serverWithTrusted(t, []string{"127.0.0.0/8", "10.0.0.0/8"})
	cases := []struct {
		name   string
		server *Server
		remote string
		xff    string
		want   string
	}{
		{"no forwarded header", loopbackOnly, "203.0.113.9:51000", "", "203.0.113.9"},
		{"untrusted peer cannot spoof", loopbackOnly, "203.0.113.9:51000", "198.51.100.7", "203.0.113.9"},
		{"loopback terminator is trusted", loopbackOnly, "127.0.0.1:8080", "203.0.113.9", "203.0.113.9"},
		{"injected front entry is ignored", loopbackOnly, "127.0.0.1:8080", "6.6.6.6, 203.0.113.9", "203.0.113.9"},
		{"trusted chain is walked", withLAN, "127.0.0.1:8080", "198.51.100.7, 10.0.0.5", "198.51.100.7"},
		{"all hops trusted takes the leftmost", withLAN, "127.0.0.1:8080", "10.0.0.9, 10.0.0.5", "10.0.0.9"},
		{"garbage at the front is never reached", loopbackOnly, "127.0.0.1:8080", "not-an-ip, 203.0.113.9", "203.0.113.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.server.clientIP(clientIPRequest(tc.remote, tc.xff)); got != tc.want {
				t.Errorf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	if _, err := parseTrustedProxies([]string{"banana"}); err == nil {
		t.Fatal("expected an error for a non-CIDR entry")
	}
	if _, err := parseTrustedProxies([]string{"192.168.0.1"}); err != nil {
		t.Fatalf("a bare IP should be accepted: %v", err)
	}
}
