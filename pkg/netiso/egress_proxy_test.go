package netiso

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestIsBlockedIPCoversSSRFAndMappedIPv6(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.5",
		"172.16.0.1",
		"192.168.1.1",
		"100.64.0.1",
		"::1",
		"fe80::1",
		"fc00::1",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip) {
			t.Errorf("expected %s to be blocked as SSRF/private", s)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "151.101.0.223", "2606:4700:4700::1111"}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestEgressProxyBlocksSSRFAndAllowsConfiguredUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ALLOWLIST_UPSTREAM_OK"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	sock := filepath.Join(t.TempDir(), "egress.sock")
	proxy, err := StartEgressProxy(sock, Policy{
		AllowedHosts:        []string{"pypi.org"},
		AllowLoopbackTarget: upAddr,
	})
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer proxy.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}

	// 1. Blocked SSRF vectors
	for _, url := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:22/",
		"http://10.0.0.1/",
		"http://[::ffff:169.254.169.254]/",
		"http://evil.example.com/",
	} {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("proxy GET %s transport err: %v", url, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 for %s, got %d", url, resp.StatusCode)
		}
	}

	// 2. Allowed upstream
	resp, err := client.Get("http://" + upAddr + "/health")
	if err != nil {
		t.Fatalf("allowed upstream failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ALLOWLIST_UPSTREAM_OK" {
		t.Fatalf("expected 200 ALLOWLIST_UPSTREAM_OK, got %d %q", resp.StatusCode, string(body))
	}
}
