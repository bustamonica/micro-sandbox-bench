package netiso

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Policy configures domain allowlisting and SSRF IP-range containment for the
// host-side Unix-domain-socket egress proxy.
type Policy struct {
	AllowedHosts        []string // exact hostnames or "*.suffix" wildcards
	AllowLoopbackTarget string   // optional "127.0.0.1:<port>" explicitly permitted for self-contained upstream testing
}

// ProxyStats tracks allowed and SSRF-blocked egress attempts.
type ProxyStats struct {
	AllowedCount atomic.Int64
	BlockedCount atomic.Int64
}

// EgressProxy listens on a host Unix domain socket mounted read-only into a
// network-namespaced (--unshare-net / --network=none) sandbox. It enforces:
//  1. Domain allowlisting before dialing.
//  2. DNS-rebinding-safe dial-time IP validation inside net.Dialer.Control,
//     blocking loopback, RFC1918, cloud metadata (169.254.0.0/16), CGNAT,
//     ULA, unspecified, multicast, and IPv4-mapped IPv6 bypass addresses.
type EgressProxy struct {
	sockPath string
	policy   Policy
	listener net.Listener
	server   *http.Server
	Stats    ProxyStats
	closeMu  sync.Once
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // Unspecified / current network
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC1918
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local & AWS/GCP/Azure IMDS
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("::/128"),          // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),         // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),        // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
}

// IsBlockedIP returns true if ip falls in any private, loopback, link-local,
// cloud-metadata, or IPv4-mapped-IPv6 private prefix.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	// Unmap ::ffff:169.254.169.254 -> 169.254.169.254 so IPv4-mapped IPv6
	// addresses cannot bypass IPv4 CIDR checks!
	unmapped := ip.Unmap()
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

// StartEgressProxy creates and serves a Unix-socket HTTP proxy at sockPath.
func StartEgressProxy(sockPath string, policy Policy) (*EgressProxy, error) {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen egress uds %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o666)

	p := &EgressProxy{
		sockPath: sockPath,
		policy:   policy,
		listener: ln,
	}

	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.handleHTTP),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = p.server.Serve(ln)
	}()
	return p, nil
}

func (p *EgressProxy) Close() error {
	var err error
	p.closeMu.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		err = p.server.Shutdown(ctx)
		_ = os.Remove(p.sockPath)
	})
	return err
}

func (p *EgressProxy) isHostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, pat := range p.policy.AllowedHosts {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(host, pat[1:]) {
			return true
		}
	}
	return false
}

// safeDialer enforces dial-time IP validation inside syscall Control right
// before connect(2), preventing DNS rebinding TOCTOU bypasses.
func (p *EgressProxy) safeDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			if p.policy.AllowLoopbackTarget != "" && address == p.policy.AllowLoopbackTarget {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("ssrf blocked: invalid dial addr %q", address)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || IsBlockedIP(addr) {
				return fmt.Errorf("ssrf blocked: destination IP %s is in a restricted range", host)
			}
			return nil
		},
	}
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	targetAddr := r.URL.Host
	if r.Method == http.MethodConnect || targetAddr == "" {
		targetAddr = r.Host
	}
	targetHost := r.URL.Hostname()
	if targetHost == "" {
		if h, _, err := net.SplitHostPort(targetAddr); err == nil {
			targetHost = h
		} else {
			targetHost = targetAddr
		}
	}

	// Explicit test upstream shortcut (only when configured by test harness)
	explicitAllowed := p.policy.AllowLoopbackTarget != "" && targetAddr == p.policy.AllowLoopbackTarget

	// 1. Reject raw restricted IP literals immediately
	if ip, err := netip.ParseAddr(strings.Trim(targetHost, "[]")); err == nil {
		if !explicitAllowed && IsBlockedIP(ip) {
			p.Stats.BlockedCount.Add(1)
			http.Error(w, fmt.Sprintf("403 SSRF blocked: restricted IP %s", ip.Unmap()), http.StatusForbidden)
			return
		}
	}

	// 2. Enforce domain allowlist
	if !explicitAllowed && !p.isHostAllowed(targetHost) {
		p.Stats.BlockedCount.Add(1)
		http.Error(w, fmt.Sprintf("403 egress blocked: host %q not in allowlist", targetHost), http.StatusForbidden)
		return
	}

	// 3. Forward via DNS-rebinding-safe dialer
	dialer := p.safeDialer()
	if r.Method == http.MethodConnect {
		upConn, err := dialer.DialContext(r.Context(), "tcp", targetAddr)
		if err != nil {
			p.Stats.BlockedCount.Add(1)
			http.Error(w, "403 dial blocked: "+err.Error(), http.StatusForbidden)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hijacker.Hijack()
		if err != nil {
			upConn.Close()
			return
		}
		p.Stats.AllowedCount.Add(1)
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { defer upConn.Close(); defer clientConn.Close(); _, _ = io.Copy(upConn, clientConn) }()
		go func() { defer upConn.Close(); defer clientConn.Close(); _, _ = io.Copy(clientConn, upConn) }()
		return
	}

	transport := &http.Transport{DialContext: dialer.DialContext}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = r.Host
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		p.Stats.BlockedCount.Add(1)
		http.Error(w, "403 upstream blocked: "+err.Error(), http.StatusForbidden)
		return
	}
	defer resp.Body.Close()

	p.Stats.AllowedCount.Add(1)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
