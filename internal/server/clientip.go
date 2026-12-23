package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// parseTrustedProxies parses the configured trusted-proxy list. An empty
// list trusts loopback only, which matches the standard deployment where
// a local TLS terminator (tailscale serve) is the only proxy in front.
func parseTrustedProxies(list []string) ([]netip.Prefix, error) {
	if len(list) == 0 {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
		}, nil
	}
	prefixes := make([]netip.Prefix, 0, len(list))
	for _, entry := range list {
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: not a CIDR or IP address", entry)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func (s *Server) trustedProxy(ip netip.Addr) bool {
	for _, prefix := range s.trustedProxies {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP resolves the client address used for rate limiting and audit
// logs. X-Forwarded-For is honored only when the direct peer is a
// trusted proxy; the chain is then walked from the right, skipping
// trusted hops, so an entry a client injected at the front of the chain
// is never believed.
func (s *Server) clientIP(r *http.Request) string {
	peer, ok := remoteAddrIP(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !s.trustedProxy(peer) {
		return peer.String()
	}
	client := peer
	entries := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			break
		}
		client = addr.Unmap()
		if !s.trustedProxy(client) {
			break
		}
	}
	return client.String()
}

func remoteAddrIP(remoteAddr string) (netip.Addr, bool) {
	if addrPort, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return addrPort.Addr().Unmap(), true
	}
	addr, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func forwardedProto(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
		return proto
	}
	return "http"
}
