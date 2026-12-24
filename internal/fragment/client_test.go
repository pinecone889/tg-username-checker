package fragment

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pinecone889/tg-username-checker/internal/model"
)

func TestNewHTTPClient_SecurityDefaults(t *testing.T) {
	client, err := NewHTTPClient(nil, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient(nil) error: %v", err)
	}
	if client.Jar != nil {
		t.Fatalf("expected Jar == nil to prevent cookies, got %v", client.Jar)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.TLSClientConfig == nil {
		t.Fatal("expected non-nil TLSClientConfig")
	}
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must be false")
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want >= TLS 1.2 (%x)", tr.TLSClientConfig.MinVersion, tls.VersionTLS12)
	}
	if tr.Proxy != nil {
		t.Fatal("direct client should not inherit system Proxy")
	}
}

func TestNewHTTPClient_ProxySchemesAndNoLeak(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks4", "socks4a", "socks5", "socks5h"} {
		entry := &model.ProxyEntry{
			Scheme:   scheme,
			Host:     "198.51.100.10",
			Port:     1080,
			Username: "secretuser",
			Password: "secretpassword",
		}
		client, err := NewHTTPClient(entry, 2*time.Second)
		if err != nil {
			t.Fatalf("scheme %s failed: %v", scheme, err)
		}
		if client.Jar != nil {
			t.Fatalf("scheme %s must keep Jar == nil", scheme)
		}
	}

	if _, err := NewHTTPClient(&model.ProxyEntry{Scheme: "ftp", Host: "198.51.100.10", Port: 21}, time.Second); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}

	// Ensure credentials are redacted from sanitized errors.
	sanitized := sanitizeErrString(`Get "https://fragment.com": proxyconnect tcp: http://alice:s3cr3t@198.51.100.10:8080: refused`)
	if strings.Contains(sanitized, "alice") || strings.Contains(sanitized, "s3cr3t") {
		t.Fatalf("credentials leaked in sanitized error: %q", sanitized)
	}
}

func TestCheckUsername_ZeroCookiesAndRedirect(t *testing.T) {
	var seenCookie, seenAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/username/durov", func(w http.ResponseWriter, r *http.Request) {
		seenCookie = r.Header.Get("Cookie")
		seenAuth = r.Header.Get("Authorization")
		http.SetCookie(w, &http.Cookie{Name: "stel_ssid", Value: "should_never_be_stored"})
		_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-taken">Taken</span>`))
	})
	mux.HandleFunc("/username/zqxwvk94821m", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Errorf("cookie leaked on redirect flow: %q", r.Header.Get("Cookie"))
		}
		http.Redirect(w, r, "/?query=zqxwvk94821m", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Errorf("cookie leaked on redirected query: %q", r.Header.Get("Cookie"))
		}
		if r.URL.Query().Get("query") == "zqxwvk94821m" {
			_, _ = w.Write([]byte(`<table><tr data-username="@other"><td class="tm-status-avail">On auction</td></tr><tr data-username="@zqxwvk94821m"><td class="tm-status-unavail">Unavailable</td></tr></table>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := NewHTTPClient(nil, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	res1 := CheckUsername(context.Background(), client, srv.URL+"/", "@Durov", false)
	if res1.Status != model.StatusTaken || res1.HTTPStatus != 200 || res1.Username != "durov" || res1.CheckedAt == "" {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if seenCookie != "" || seenAuth != "" {
		t.Fatalf("unexpected headers: Cookie=%q Auth=%q", seenCookie, seenAuth)
	}

	// Second call must NOT send cookie set by first response.
	res2 := CheckUsername(context.Background(), client, srv.URL, "zqxwvk94821m", false)
	if res2.Status != model.StatusAvailable {
		t.Fatalf("expected AVAILABLE on redirect, got %+v", res2)
	}

	// CheckProxyReachable should return ok for 200 without CF.
	if _, ok, reason := CheckProxyReachable(context.Background(), client, srv.URL); !ok {
		t.Fatalf("expected reachable proxy, got ok=%v reason=%q", ok, reason)
	}
}

func TestCheckProxyReachable_RejectsCloudflareAndNon200(t *testing.T) {
	srvCF := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<title>Just a moment...</title>`))
	}))
	defer srvCF.Close()

	srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv403.Close()

	client, _ := NewHTTPClient(nil, 5*time.Second)
	if _, ok, reason := CheckProxyReachable(context.Background(), client, srvCF.URL); ok || reason != "Cloudflare challenge" {
		t.Fatalf("CF check -> ok=%v reason=%q", ok, reason)
	}
	if _, ok, reason := CheckProxyReachable(context.Background(), client, srv403.URL); ok || reason != "HTTP 403" {
		t.Fatalf("403 check -> ok=%v reason=%q", ok, reason)
	}
}

func TestSOCKS4aHandshakeAndCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		done <- buf[:n]
		// Grant request.
		_, _ = conn.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
		_, _ = io.Copy(io.Discard, conn)
	}()

	d := newSOCKS4Dialer(ln.Addr().String(), "myuser", nil, 2*time.Second)
	conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	_ = conn.Close()

	req := <-done
	if len(req) < 10 {
		t.Fatalf("request too short: %v", req)
	}
	if req[0] != 0x04 || req[1] != 0x01 {
		t.Fatalf("unexpected header: %x %x", req[0], req[1])
	}
	if port := binary.BigEndian.Uint16(req[2:4]); port != 443 {
		t.Fatalf("port = %d, want 443", port)
	}
	if string(req[4:8]) != string([]byte{0, 0, 0, 1}) {
		t.Fatalf("expected SOCKS4a magic IP 0.0.0.1, got %v", req[4:8])
	}
	rest := string(req[8:])
	if rest != "myuser\x00example.com\x00" {
		t.Fatalf("unexpected trailing payload: %q", rest)
	}

	// Verify context cancellation unblocks a stalled proxy handshake.
	lnHang, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hang: %v", err)
	}
	defer lnHang.Close()
	go func() {
		conn, err := lnHang.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(3 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	dHang := newSOCKS4Dialer(lnHang.Addr().String(), "", nil, 5*time.Second)
	start := time.Now()
	if _, err := dHang.DialContext(ctx, "tcp", "198.51.100.2:443"); err == nil {
		t.Fatal("expected context deadline error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("context cancel took too long: %v", elapsed)
	}
}

func splitHostPortMust(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", pStr, err)
	}
	return h, p
}

func relayConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func TestKillSwitchDialer_BlocksNonProxyAddress(t *testing.T) {
	ks := newKillSwitchDialer("198.51.100.10:8080", 2*time.Second)
	if _, err := ks.DialContext(context.Background(), "tcp", "198.51.100.99:443"); !errors.Is(err, errProxyKillSwitch) {
		t.Fatalf("DialContext non-proxy err = %v, want %v", err, errProxyKillSwitch)
	}
	if _, err := ks.Dial("tcp", "198.51.100.10:8081"); !errors.Is(err, errProxyKillSwitch) {
		t.Fatalf("Dial wrong port err = %v, want %v", err, errProxyKillSwitch)
	}

	// Verify HTTP and HTTPS proxy clients wire the kill-switch directly on Transport.DialContext.
	for _, scheme := range []string{"http", "https"} {
		c, err := NewHTTPClient(&model.ProxyEntry{Scheme: scheme, Host: "198.51.100.10", Port: 8080}, 2*time.Second)
		if err != nil {
			t.Fatalf("NewHTTPClient(%s): %v", scheme, err)
		}
		tr := c.Transport.(*http.Transport)
		if _, err := tr.DialContext(context.Background(), "tcp", "198.51.100.99:443"); !errors.Is(err, errProxyKillSwitch) {
			t.Fatalf("%s transport DialContext non-proxy err = %v, want %v", scheme, err, errProxyKillSwitch)
		}
	}

	// Verify SOCKS4 dialer blocks mismatched target proxy address via killSwitchDialer.
	d := newSOCKS4Dialer("198.51.100.99:1080", "", ks, 2*time.Second)
	if _, err := d.DialContext(context.Background(), "tcp", "example.com:443"); !errors.Is(err, errProxyKillSwitch) {
		t.Fatalf("socks4 mismatched proxy err = %v, want %v", err, errProxyKillSwitch)
	}
}

func TestHTTPProxy_RedirectTraversesProxyWithZeroDirectHits(t *testing.T) {
	var proxyCount, proxyHits, directHits atomic.Int64

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") == "yes" {
			proxyHits.Add(1)
		} else {
			directHits.Add(1)
		}
		if r.URL.Path == "/username/free" {
			http.Redirect(w, r, "/?query=free", http.StatusFound)
			return
		}
		if r.URL.Query().Get("query") == "free" {
			_, _ = w.Write([]byte(`<table><tr data-username="@free"><td class="tm-status-unavail">Unavailable</td></tr></table>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()

	fwdClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCount.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Set("X-Via-Mock-Proxy", "yes")
		resp, err := fwdClient.Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockProxy.Close()

	ph, pp := splitHostPortMust(t, mockProxy.Listener.Addr().String())
	client, err := NewHTTPClient(&model.ProxyEntry{Scheme: "http", Host: ph, Port: pp}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	defer client.CloseIdleConnections()

	res := CheckUsername(context.Background(), client, target.URL, "free", false)
	if res.Status != model.StatusAvailable {
		t.Fatalf("status = %v, want AVAILABLE (details=%q)", res.Status, res.Details)
	}
	if proxyCount.Load() != 2 || proxyHits.Load() != 2 {
		t.Fatalf("expected 2 proxied requests (initial + 302 redirect), got proxyCount=%d proxyHits=%d", proxyCount.Load(), proxyHits.Load())
	}
	if directHits.Load() != 0 {
		t.Fatalf("LEAK: directHits = %d, want 0", directHits.Load())
	}
}

func TestSOCKS5Proxy_RemoteDomainATYP03AndRedirect(t *testing.T) {
	var proxyHits, targetHits atomic.Int64
	var seenATYP atomic.Int32
	var seenDomain atomic.Value

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/username/free" {
			http.Redirect(w, r, "http://fragment.invalid/?query=free", http.StatusFound)
			return
		}
		if r.URL.Query().Get("query") == "free" {
			_, _ = w.Write([]byte(`<table><tr data-username="@free"><td class="tm-status-unavail">Unavailable</td></tr></table>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()
	targetAddr := target.Listener.Addr().String()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Method negotiation.
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00}) // no auth

				// CONNECT request.
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				seenATYP.Store(int32(req[3]))
				if req[3] != 0x03 {
					// Fail if client resolved DNS locally instead of sending domain ATYP 0x03.
					_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				lenBuf := make([]byte, 1)
				if _, err := io.ReadFull(c, lenBuf); err != nil {
					return
				}
				domainBuf := make([]byte, int(lenBuf[0]))
				if _, err := io.ReadFull(c, domainBuf); err != nil {
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(c, portBuf); err != nil {
					return
				}
				seenDomain.Store(string(domainBuf))

				upstream, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				proxyHits.Add(1)
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				relayConns(c, upstream)
			}(conn)
		}
	}()

	ph, pp := splitHostPortMust(t, ln.Addr().String())
	client, err := NewHTTPClient(&model.ProxyEntry{Scheme: "socks5", Host: ph, Port: pp}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient(socks5): %v", err)
	}
	defer client.CloseIdleConnections()

	// Use non-resolvable RFC 2606 domain to guarantee zero local DNS resolution.
	res := CheckUsername(context.Background(), client, "http://fragment.invalid", "free", false)
	if res.Status != model.StatusAvailable {
		t.Fatalf("status = %v, want AVAILABLE (details=%q)", res.Status, res.Details)
	}
	if got := seenATYP.Load(); got != 0x03 {
		t.Fatalf("SOCKS5 ATYP = 0x%02x, want 0x03 (domain)", got)
	}
	if dom, _ := seenDomain.Load().(string); dom != "fragment.invalid" {
		t.Fatalf("SOCKS5 domain = %q, want fragment.invalid", dom)
	}
	if proxyHits.Load() == 0 || targetHits.Load() != 2 {
		t.Fatalf("expected SOCKS5 tunnel + redirect, got proxyHits=%d targetHits=%d", proxyHits.Load(), targetHits.Load())
	}
}

func TestSOCKS4aProxy_RemoteHostnameAndTunnel(t *testing.T) {
	var proxyHits, targetHits atomic.Int64
	var seenDomain atomic.Value

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/username/durov" {
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-taken">Taken</span>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()
	targetAddr := target.Listener.Addr().String()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 8)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if hdr[0] != 0x04 || hdr[1] != 0x01 || hdr[4] != 0 || hdr[5] != 0 || hdr[6] != 0 || hdr[7] != 1 {
					_, _ = c.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				readNullTerm := func() (string, bool) {
					var b []byte
					one := make([]byte, 1)
					for {
						if _, err := io.ReadFull(c, one); err != nil {
							return "", false
						}
						if one[0] == 0x00 {
							return string(b), true
						}
						b = append(b, one[0])
					}
				}
				if _, ok := readNullTerm(); !ok { // userid
					return
				}
				domain, ok := readNullTerm()
				if !ok {
					return
				}
				seenDomain.Store(domain)

				upstream, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				proxyHits.Add(1)
				_, _ = c.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
				relayConns(c, upstream)
			}(conn)
		}
	}()

	ph, pp := splitHostPortMust(t, ln.Addr().String())
	client, err := NewHTTPClient(&model.ProxyEntry{Scheme: "socks4a", Host: ph, Port: pp, Username: "u1"}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient(socks4a): %v", err)
	}
	defer client.CloseIdleConnections()

	res := CheckUsername(context.Background(), client, "http://fragment.invalid", "durov", false)
	if res.Status != model.StatusTaken {
		t.Fatalf("status = %v, want TAKEN (details=%q)", res.Status, res.Details)
	}
	if dom, _ := seenDomain.Load().(string); dom != "fragment.invalid" {
		t.Fatalf("SOCKS4a domain = %q, want fragment.invalid", dom)
	}
	if proxyHits.Load() != 1 || targetHits.Load() != 1 {
		t.Fatalf("expected SOCKS4a tunnel hit, got proxyHits=%d targetHits=%d", proxyHits.Load(), targetHits.Load())
	}
}

func TestDeadProxy_ZeroDirectHits(t *testing.T) {
	var directHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-taken">Taken</span>`))
	}))
	defer target.Close()

	// Allocate and immediately close a local port so the proxy is dead.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead port: %v", err)
	}
	ph, pp := splitHostPortMust(t, deadLn.Addr().String())
	_ = deadLn.Close()

	for _, scheme := range []string{"http", "socks4a", "socks5"} {
		client, err := NewHTTPClient(&model.ProxyEntry{Scheme: scheme, Host: ph, Port: pp}, 2*time.Second)
		if err != nil {
			t.Fatalf("NewHTTPClient(%s): %v", scheme, err)
		}
		res := CheckUsername(context.Background(), client, target.URL, "durov", false)
		client.CloseIdleConnections()
		if res.Status != model.StatusError {
			t.Fatalf("dead %s proxy status = %v, want ERROR", scheme, res.Status)
		}
	}
	if directHits.Load() != 0 {
		t.Fatalf("LEAK: dead proxies hit target directly %d times", directHits.Load())
	}
}
