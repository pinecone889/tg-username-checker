package proxies

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

func TestParseListMixedFormatsAndComments(t *testing.T) {
	raw := `
# full line comment
   
1.1.1.1:8080 # inline comment
http://2.2.2.2:8080
https://3.3.3.3:8443
socks4://4.4.4.4:1080
socks5://5.5.5.5:1080
http://alice:s3cr3t#1@6.6.6.6:3128 # trailing note
bob:pass99@7.7.7.7:8000
8.8.8.8:9000:carol:pw:with:colon
[2001:db8::1]:8080
socks5://dave:p%40ss@[2001:db8::2]:1080
[2001:db8::3]:8081:eve:secret
# duplicates
http://1.1.1.1:8080
http://alice:s3cr3t#1@6.6.6.6:3128
# invalid
not-a-proxy
ftp://9.9.9.9:21
10.0.0.1:0
10.0.0.2:65536
10.0.0.3:abc
999.999.999.999:8080
`

	entries, rejected, duplicates := ParseList(raw, "http")
	if len(entries) != 11 {
		t.Fatalf("expected 11 parsed entries, got %d (rejected=%d, duplicates=%d)", len(entries), rejected, duplicates)
	}
	if duplicates != 2 {
		t.Fatalf("expected 2 duplicates, got %d", duplicates)
	}
	if rejected != 6 {
		t.Fatalf("expected 6 rejected entries, got %d", rejected)
	}

	// Verify scheme & auth parsing + masking.
	want := []struct {
		scheme  string
		host    string
		port    int
		user    string
		pass    string
		display string
	}{
		{"http", "1.1.1.1", 8080, "", "", "http://1.1.1.1:8080"},
		{"http", "2.2.2.2", 8080, "", "", "http://2.2.2.2:8080"},
		{"https", "3.3.3.3", 8443, "", "", "https://3.3.3.3:8443"},
		{"socks4", "4.4.4.4", 1080, "", "", "socks4://4.4.4.4:1080"},
		{"socks5", "5.5.5.5", 1080, "", "", "socks5://5.5.5.5:1080"},
		{"http", "6.6.6.6", 3128, "alice", "s3cr3t#1", "http://***@6.6.6.6:3128"},
		{"http", "7.7.7.7", 8000, "bob", "pass99", "http://***@7.7.7.7:8000"},
		{"http", "8.8.8.8", 9000, "carol", "pw:with:colon", "http://***@8.8.8.8:9000"},
		{"http", "2001:db8::1", 8080, "", "", "http://[2001:db8::1]:8080"},
		{"socks5", "2001:db8::2", 1080, "dave", "p@ss", "socks5://***@[2001:db8::2]:1080"},
		{"http", "2001:db8::3", 8081, "eve", "secret", "http://***@[2001:db8::3]:8081"},
	}

	for i, w := range want {
		got := entries[i]
		if got.Scheme != w.scheme || got.Host != w.host || got.Port != w.port ||
			got.Username != w.user || got.Password != w.pass || got.Display != w.display {
			t.Errorf("entry[%d] mismatch:\n got: %+v\nwant: %+v", i, got, w)
		}
		if w.pass != "" && strings.Contains(got.Display, w.pass) {
			t.Errorf("entry[%d] Display leaked password: %q", i, got.Display)
		}
		if w.user != "" && strings.Contains(got.Display, w.user) {
			t.Errorf("entry[%d] Display leaked username: %q", i, got.Display)
		}
	}
}

func TestParseListDefaultSchemeSwitching(t *testing.T) {
	raw := "1.2.3.4:1080\nuser:pass@5.6.7.8:1081\n9.9.9.9:8080:u:p"
	entries, rejected, dupes := ParseList(raw, "socks5")
	if rejected != 0 || dupes != 0 || len(entries) != 3 {
		t.Fatalf("unexpected parse counts: len=%d rejected=%d dupes=%d", len(entries), rejected, dupes)
	}
	for i, e := range entries {
		if e.Scheme != "socks5" {
			t.Errorf("entry[%d]: expected socks5, got %q", i, e.Scheme)
		}
	}

	// Supported schemes normalize accurately; unrecognized falls back to http.
	for _, tc := range []struct{ in, want string }{
		{"http", "http"},
		{"HTTPS", "https"},
		{"socks4", "socks4"},
		{"SOCKS5", "socks5"},
		{"ftp", "http"},
		{"", "http"},
	} {
		if got := NormalizeDefaultScheme(tc.in); got != tc.want {
			t.Errorf("NormalizeDefaultScheme(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	entries, _, _ = ParseList("1.2.3.4:8080", "ftp")
	if len(entries) != 1 || entries[0].Scheme != "http" {
		t.Fatalf("expected fallback to http, got %+v", entries)
	}
}

func TestParseListRejectsLocalAndUnsafeHosts(t *testing.T) {
	unsafe := []string{
		"127.0.0.1:8080",
		"127.0.0.2:8080",
		"http://127.255.255.254:3128",
		"0.0.0.0:8080",
		"localhost:8080",
		"localhost.:8080",
		"sub.localhost.:8080",
		"LOCALHOST:8080",
		"[::1]:8080",
		"[::]:8080",
		"[::ffff:127.0.0.1]:8080",
		"[fe80::1]:8080",
		"169.254.1.1:8080",
		"224.0.0.1:8080",
		"[ff02::1]:8080",
		"0x7f000001:8080",
		"0x7f.0.0.1:8080",
		"0x7f.0x0.0x0.0x1:8080",
		"0x0:8080",
		"0xa9fea9fe:8080",
		"0177.0.0.1:8080",
		"2130706433:8080",
		"127.1:8080",
		"0x7f000001.:8080",
		"127.0.0.1.:8080",
	}

	entries, rejected, _ := ParseList(strings.Join(unsafe, "\n"), "http")
	if len(entries) != 0 {
		t.Fatalf("expected all unsafe hosts rejected, got %+v", entries)
	}
	if rejected != len(unsafe) {
		t.Fatalf("expected %d rejected, got %d", len(unsafe), rejected)
	}
}

func TestCredentialMaskingInJSONAndStats(t *testing.T) {
	mgr := NewManager(nil)
	mgr.SetMode(model.ProxyModeCustom)
	parsed, rejected, dupes := mgr.LoadCustom("http://superuser:topsecret99@198.51.100.10:8080", "http")
	if parsed != 1 || rejected != 0 || dupes != 0 {
		t.Fatalf("unexpected load result: parsed=%d rejected=%d dupes=%d", parsed, rejected, dupes)
	}

	stats := mgr.Stats()
	data, err := json.Marshal(stats)
	if err != nil {
		t.Fatalf("marshal stats: %v", err)
	}
	s := string(data)
	if strings.Contains(s, "topsecret99") || strings.Contains(s, "superuser") {
		t.Fatalf("ProxyStats JSON leaked credentials: %s", s)
	}
	if !strings.Contains(s, "http://***@198.51.100.10:8080") {
		t.Fatalf("expected masked display in ProxyStats JSON, got: %s", s)
	}

	entry := mgr.Next()
	if entry == nil {
		t.Fatal("expected entry from Next()")
	}
	entryJSON, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	if strings.Contains(string(entryJSON), "topsecret99") || strings.Contains(string(entryJSON), "superuser") {
		t.Fatalf("ProxyEntry JSON leaked credentials: %s", string(entryJSON))
	}
}

func TestRotationQuarantineAndDuplicateUsers(t *testing.T) {
	mgr := NewManager(nil)
	mgr.SetMode(model.ProxyModeCustom)

	// Two entries share host:port with different users -> same masked Display, distinct canonical keys!
	parsed, _, _ := mgr.LoadCustom("http://u1:p1@203.0.113.1:8080\nhttp://u2:p2@203.0.113.1:8080\nhttp://203.0.113.2:8080", "http")
	if parsed != 3 {
		t.Fatalf("expected 3 entries, got %d", parsed)
	}

	// Quarantine ONLY the first user using EntryKey.
	p1 := mgr.Next()
	k1 := EntryKey(p1)
	if p1.Username != "u1" {
		t.Fatalf("expected u1 first, got %s", p1.Username)
	}
	mgr.ReportFailure(k1, false)
	// First failure does NOT quarantine yet.
	if mgr.Stats().Quarantined != 0 {
		t.Fatalf("expected 0 quarantined after 1 failure, got %d", mgr.Stats().Quarantined)
	}
	// Success resets failure streak.
	mgr.ReportSuccess(k1, 42)
	mgr.ReportFailure(k1, true)
	if mgr.Stats().Quarantined != 0 {
		t.Fatalf("expected streak reset after success, got %d quarantined", mgr.Stats().Quarantined)
	}
	// Second consecutive hardBan/403/429 quarantines ONLY u1.
	mgr.ReportFailure(k1, true)
	if mgr.Stats().Quarantined != 1 {
		t.Fatalf("expected 1 quarantined after 2 consecutive failures, got %d", mgr.Stats().Quarantined)
	}

	// Verify rotation never returns quarantined u1, while u2 (same Display!) stays active.
	seenUsers := map[string]bool{}
	for i := 0; i < 10; i++ {
		next := mgr.Next()
		if next == nil {
			t.Fatal("expected non-nil active proxy")
		}
		if EntryKey(next) == k1 {
			t.Fatalf("quarantined proxy %s was returned by Next()", k1)
		}
		seenUsers[next.Host+":"+next.Username] = true
	}
	if !seenUsers["203.0.113.1:u2"] || !seenUsers["203.0.113.2:"] {
		t.Fatalf("expected rotation across u2 and second host, saw: %+v", seenUsers)
	}
}

func TestModeSwitchingPreservesPools(t *testing.T) {
	mgr := NewManager(nil)
	mgr.LoadCustom("198.51.100.1:8080", "http")
	if mgr.Next() != nil {
		t.Fatal("expected nil in direct mode")
	}

	mgr.SetMode(model.ProxyModeCustom)
	if p := mgr.Next(); p == nil || p.Host != "198.51.100.1" {
		t.Fatalf("expected custom proxy, got %+v", p)
	}

	mgr.SetMode(model.ProxyModeGitHub)
	if p := mgr.Next(); p != nil {
		t.Fatalf("expected nil in empty github mode, got %+v", p)
	}

	mgr.SetMode(model.ProxyModeCustom)
	if p := mgr.Next(); p == nil || p.Host != "198.51.100.1" {
		t.Fatalf("expected custom pool preserved after switching modes, got %+v", p)
	}
}

func TestHealthCheckSortingCloudflareAndCancellation(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Test-Proxy") {
		case "slow":
			time.Sleep(60 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>ok slow</html>"))
		case "fast":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>ok fast</html>"))
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
		case "cf":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><title>Just a moment...</title><div class='cf-turnstile'></div></html>"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer target.Close()

	roleByHost := map[string]string{
		"198.51.100.1": "slow",
		"198.51.100.2": "forbidden",
		"198.51.100.3": "cf",
		"198.51.100.4": "fast",
	}

	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		role := roleByHost[proxy.Host]
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req2 := req.Clone(req.Context())
				req2.Header.Set("X-Test-Proxy", role)
				return http.DefaultTransport.RoundTrip(req2)
			}),
		}, nil
	}

	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom(strings.Join([]string{
		"198.51.100.1:8080",
		"198.51.100.2:8080",
		"198.51.100.3:8080",
		"198.51.100.4:8080",
	}, "\n"), "http")

	var progressCalls atomic.Int32
	var mu sync.Mutex
	var lastChecking bool
	stats := mgr.HealthCheck(context.Background(), target.URL, 10, 2*time.Second, func(s model.ProxyStats) {
		progressCalls.Add(1)
		mu.Lock()
		lastChecking = s.Checking
		mu.Unlock()
	})

	if stats.Alive != 2 {
		t.Fatalf("expected 2 alive proxies (fast & slow), got %d (stats=%+v)", stats.Alive, stats)
	}
	if stats.Checking {
		t.Fatal("expected final Checking=false")
	}
	if progressCalls.Load() < 2 {
		t.Fatalf("expected multiple progress callbacks, got %d", progressCalls.Load())
	}
	mu.Lock()
	if lastChecking {
		t.Fatal("expected last progress callback to report Checking=false")
	}
	mu.Unlock()

	// Fastest alive proxy must be sorted first.
	if len(stats.Sample) < 2 || stats.Sample[0].Display != "http://198.51.100.4:8080" {
		t.Fatalf("expected fast proxy sorted first, got %+v", stats.Sample)
	}
	if stats.Sample[0].LatencyMS > stats.Sample[1].LatencyMS {
		t.Fatalf("expected ascending latency sort, got %d > %d", stats.Sample[0].LatencyMS, stats.Sample[1].LatencyMS)
	}

	// Next() must rotate only across the 2 alive proxies.
	for i := 0; i < 6; i++ {
		p := mgr.Next()
		if p == nil || !p.Alive {
			t.Fatalf("expected alive proxy from Next(), got %+v", p)
		}
		if p.Host != "198.51.100.4" && p.Host != "198.51.100.1" {
			t.Fatalf("dead/CF proxy returned by Next(): %+v", p)
		}
	}

	// Context cancellation test.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelledStats := mgr.HealthCheck(cancelCtx, target.URL, 10, 2*time.Second, nil)
	if cancelledStats.Checking {
		t.Fatal("expected Checking=false after cancelled health check")
	}
}

func TestFetchGitHubPartialAndFullFailure(t *testing.T) {
	okSrv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.10:8080\n198.51.100.11:8080 # dup later\n"))
	}))
	defer okSrv1.Close()

	okSrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("socks5://198.51.100.12:1080\n198.51.100.11:8080\n127.0.0.1:9999\n"))
	}))
	defer okSrv2.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	mgr := NewManager(nil)
	mgr.SetMode(model.ProxyModeGitHub)

	fetched, rejected, dupes, err := mgr.FetchGitHub(context.Background(), []string{
		okSrv1.URL,
		failSrv.URL,
		okSrv2.URL,
	})
	if err != nil {
		t.Fatalf("expected graceful partial success, got error: %v", err)
	}
	if fetched != 3 || dupes != 1 || rejected != 1 {
		t.Fatalf("unexpected fetch counts: fetched=%d rejected=%d dupes=%d", fetched, rejected, dupes)
	}
	if mgr.Stats().Total != 3 {
		t.Fatalf("expected 3 proxies in github pool, got %d", mgr.Stats().Total)
	}

	// All failing must return an error and preserve existing pool.
	_, _, _, err = mgr.FetchGitHub(context.Background(), []string{failSrv.URL})
	if err == nil {
		t.Fatal("expected error when all GitHub sources fail")
	}
	if mgr.Stats().Total != 3 {
		t.Fatalf("expected existing github pool preserved on total failure, got %d", mgr.Stats().Total)
	}
}

func TestHealthCheckConcurrentGuard(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32

	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if hits.Add(1) == 1 {
					close(started)
				}
				<-release
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       http.NoBody,
					Header:     make(http.Header),
				}, nil
			}),
		}, nil
	}

	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("198.51.100.20:8080\n198.51.100.21:8080", "http")

	done := make(chan model.ProxyStats, 1)
	go func() {
		done <- mgr.HealthCheck(context.Background(), "https://example.invalid", 10, 2*time.Second, nil)
	}()

	<-started
	// Second overlapping call must return immediately without spawning duplicate workers.
	overlap := mgr.HealthCheck(context.Background(), "https://example.invalid", 10, 2*time.Second, nil)
	if !overlap.Checking {
		t.Fatalf("expected overlapping HealthCheck to report Checking=true, got %+v", overlap)
	}
	if overlap.Checked > overlap.CheckTotal {
		t.Fatalf("invalid progress counters: checked=%d > check_total=%d", overlap.Checked, overlap.CheckTotal)
	}

	close(release)
	final := <-done
	if final.Checking {
		t.Fatalf("expected final Checking=false, got %+v", final)
	}
	if final.Checked != 2 || final.CheckTotal != 2 {
		t.Fatalf("expected Checked=2 CheckTotal=2, got %+v", final)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 probe hits (no duplicate pool), got %d", hits.Load())
	}
}

func TestHealthCheckTargetsDualTargetAndCaptivePortal(t *testing.T) {
	type mockResp struct {
		status int
		body   string
		delay  time.Duration
	}

	responsesByHost := map[string]map[string]mockResp{
		// Both Fragment and t.me return valid 200 HTML -> alive, summed latency, single client reused.
		"198.51.100.30": {
			"https://fragment.com": {status: http.StatusOK, body: "<html><title>Fragment</title></html>", delay: 20 * time.Millisecond},
			"https://t.me":         {status: http.StatusOK, body: "<html><title>Telegram</title></html>", delay: 25 * time.Millisecond},
		},
		// Fragment OK, t.me blocked (403) -> rejected.
		"198.51.100.31": {
			"https://fragment.com": {status: http.StatusOK, body: "<html>Fragment</html>"},
			"https://t.me":         {status: http.StatusForbidden, body: "blocked"},
		},
		// Fragment OK, t.me returns captive-portal 200 without "telegram" -> rejected.
		"198.51.100.32": {
			"https://fragment.com": {status: http.StatusOK, body: "<html>Fragment</html>"},
			"https://t.me":         {status: http.StatusOK, body: "<html>Wi-Fi Login Portal</html>"},
		},
		// Fragment returns captive-portal 200 without "fragment" -> rejected immediately without hitting t.me.
		"198.51.100.33": {
			"https://fragment.com": {status: http.StatusOK, body: "<html>ISP Block Page</html>"},
			"https://t.me":         {status: http.StatusOK, body: "<html>Telegram</html>"},
		},
	}

	var mu sync.Mutex
	factoryCalls := map[string]int{}
	probedURLs := map[string][]string{}

	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		mu.Lock()
		factoryCalls[proxy.Host]++
		mu.Unlock()
		host := proxy.Host
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Accept-Language") != "en-US,en;q=0.9" {
					return nil, errors.New("missing Accept-Language header")
				}
				u := req.URL.String()
				mu.Lock()
				probedURLs[host] = append(probedURLs[host], u)
				mu.Unlock()
				mr := responsesByHost[host][u]
				if mr.delay > 0 {
					time.Sleep(mr.delay)
				}
				return &http.Response{
					StatusCode: mr.status,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(mr.body)),
				}, nil
			}),
		}, nil
	}

	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom(strings.Join([]string{
		"198.51.100.30:8080",
		"198.51.100.31:8080",
		"198.51.100.32:8080",
		"198.51.100.33:8080",
	}, "\n"), "http")

	// Empty targetURL in HealthCheck must delegate to DefaultHealthCheckURLs (fragment.com + t.me).
	stats := mgr.HealthCheck(context.Background(), "", 10, 2*time.Second, nil)
	if stats.Alive != 1 {
		t.Fatalf("expected exactly 1 alive proxy, got %d (sample=%+v)", stats.Alive, stats.Sample)
	}
	if stats.Sample[0].Display != "http://198.51.100.30:8080" {
		t.Fatalf("expected 198.51.100.30 alive, got %+v", stats.Sample[0])
	}
	if stats.Sample[0].LatencyMS < 30 {
		t.Fatalf("expected summed dual-target latency >= 30ms, got %dms", stats.Sample[0].LatencyMS)
	}

	mu.Lock()
	defer mu.Unlock()
	for host, calls := range factoryCalls {
		if calls != 1 {
			t.Errorf("expected single client reused for %s, got %d factory calls", host, calls)
		}
	}
	if len(probedURLs["198.51.100.30"]) != 2 ||
		probedURLs["198.51.100.30"][0] != "https://fragment.com" ||
		probedURLs["198.51.100.30"][1] != "https://t.me" {
		t.Errorf("unexpected probe order for passing proxy: %+v", probedURLs["198.51.100.30"])
	}
	if len(probedURLs["198.51.100.33"]) != 1 {
		t.Errorf("expected immediate stop on failed fragment.com probe, got %+v", probedURLs["198.51.100.33"])
	}
}

func TestIsExpectedTargetBody(t *testing.T) {
	cases := []struct {
		target string
		body   string
		want   bool
	}{
		{"https://fragment.com", "<html>Fragment Usernames</html>", true},
		{"https://nft.fragment.com/test", "<html>fragment nft</html>", true},
		{"https://fragment.com", "<html>captive portal login</html>", false},
		{"https://t.me", "<html>Telegram Messenger</html>", true},
		{"https://sub.t.me/s/test", "<html>telegram</html>", true},
		{"https://t.me", "<html>ISP block page</html>", false},
		{"https://evil-fragment.com", "<html>no keyword needed</html>", true},
		{"http://127.0.0.1:8080/ok", "<html>ok</html>", true},
	}
	for _, tc := range cases {
		if got := isExpectedTargetBody(tc.target, tc.body); got != tc.want {
			t.Errorf("isExpectedTargetBody(%q, %q) = %v, want %v", tc.target, tc.body, got, tc.want)
		}
	}
}

func TestHealthCheckTargetsConcurrentGuard(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var hits atomic.Int32

	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if hits.Add(1) == 1 {
					close(started)
				}
				<-release
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       http.NoBody,
					Header:     make(http.Header),
				}, nil
			}),
		}, nil
	}

	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("198.51.100.40:8080\n198.51.100.41:8080", "http")

	done := make(chan model.ProxyStats, 1)
	go func() {
		done <- mgr.HealthCheckTargets(context.Background(), []string{"http://127.0.0.1:1"}, 10, 2*time.Second, nil)
	}()

	<-started
	overlap := mgr.HealthCheckTargets(context.Background(), []string{"http://127.0.0.1:1"}, 10, 2*time.Second, nil)
	if !overlap.Checking || overlap.Checked > overlap.CheckTotal {
		t.Fatalf("unexpected overlapping HealthCheckTargets stats: %+v", overlap)
	}

	close(release)
	final := <-done
	if final.Checking || final.Checked != 2 || final.CheckTotal != 2 || hits.Load() != 2 {
		t.Fatalf("unexpected final HealthCheckTargets state: final=%+v hits=%d", final, hits.Load())
	}
}

func TestHealthCheckFactoryErrorMarksDead(t *testing.T) {
	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return nil, errors.New("dial setup failed")
	}
	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("198.51.100.5:8080", "http")
	stats := mgr.HealthCheck(context.Background(), "http://127.0.0.1:1", 10, time.Second, nil)
	if stats.Alive != 0 {
		t.Fatalf("expected 0 alive when factory fails, got %d", stats.Alive)
	}
}

func TestDefaultGitHubURLsDerivedFromSources(t *testing.T) {
	if len(DefaultProxySources) == 0 || len(DefaultGitHubURLs) != len(DefaultProxySources) {
		t.Fatalf("DefaultGitHubURLs len=%d != DefaultProxySources len=%d", len(DefaultGitHubURLs), len(DefaultProxySources))
	}
	for i, s := range DefaultProxySources {
		if DefaultGitHubURLs[i] != s.URL {
			t.Fatalf("mismatch at %d: %q != %q", i, DefaultGitHubURLs[i], s.URL)
		}
	}
}

func TestFetchSourcesPriorityInterleavingAndSchemes(t *testing.T) {
	tier1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.1:1080\n198.51.100.2:1080\n"))
	}))
	defer tier1.Close()

	tier2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.1:8080\n203.0.113.2:8080\n"))
	}))
	defer tier2.Close()

	mgr := NewManager(nil)
	mgr.SetMode(model.ProxyModeGitHub)
	fetched, rejected, dupes, err := mgr.FetchSources(context.Background(), []ProxySource{
		{Name: "t2", URL: tier2.URL, DefaultScheme: "http", Priority: 2},
		{Name: "t1", URL: tier1.URL, DefaultScheme: "socks5", Priority: 1},
	})
	if err != nil || fetched != 4 || rejected != 0 || dupes != 0 {
		t.Fatalf("unexpected fetch: fetched=%d rejected=%d dupes=%d err=%v", fetched, rejected, dupes, err)
	}

	stats := mgr.Stats()
	if len(stats.Sample) != 4 {
		t.Fatalf("expected 4 samples, got %d", len(stats.Sample))
	}
	// Tier 1 socks5 entries must appear ahead of Tier 2 http entries.
	if stats.Sample[0].Scheme != "socks5" || stats.Sample[1].Scheme != "socks5" {
		t.Fatalf("expected Tier 1 socks5 entries first, got %+v", stats.Sample)
	}
	if stats.Sample[2].Scheme != "http" || stats.Sample[3].Scheme != "http" {
		t.Fatalf("expected Tier 2 http entries after Tier 1, got %+v", stats.Sample)
	}
}

func TestHealthCheckWithTargetEarlyCancelAndStats(t *testing.T) {
	slowStarted := make(chan struct{}, 10)
	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		host := proxy.Host
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasPrefix(host, "198.51.100.") {
					time.Sleep(5 * time.Millisecond)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("ok")),
					}, nil
				}
				select {
				case slowStarted <- struct{}{}:
				default:
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		}, nil
	}

	mgr := NewManager(factory)
	mgr.SetMode(model.ProxyModeCustom)
	// 3 fast alive proxies + 5 stalled proxies; targetAlive=2 must cancel stalled probes promptly.
	mgr.LoadCustom(strings.Join([]string{
		"socks5://198.51.100.1:1080",
		"http://198.51.100.2:8080",
		"socks5://198.51.100.3:1080",
		"http://203.0.113.1:8080",
		"http://203.0.113.2:8080",
		"http://203.0.113.3:8080",
		"http://203.0.113.4:8080",
		"http://203.0.113.5:8080",
	}, "\n"), "http")

	start := time.Now()
	stats := mgr.HealthCheckWithTarget(context.Background(), []string{"http://127.0.0.1:1"}, 8, 2, 5*time.Second, nil)
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("expected fast early cancellation after targetAlive=2, took %s", elapsed)
	}
	if stats.Checking {
		t.Fatal("expected Checking=false after completion")
	}
	if stats.Alive < 2 {
		t.Fatalf("expected at least 2 alive proxies, got %+v", stats)
	}
	if stats.Checked != stats.Alive {
		t.Fatalf("canceled stalled probes must not increment Checked: checked=%d alive=%d", stats.Checked, stats.Alive)
	}
	if stats.TargetAlive != 2 {
		t.Fatalf("expected TargetAlive=2, got %d", stats.TargetAlive)
	}
	if len(stats.Protocols) == 0 {
		t.Fatalf("expected non-empty Protocols breakdown, got %+v", stats)
	}
	if stats.BestLatencyMS <= 0 || stats.AvgLatencyMS < stats.BestLatencyMS {
		t.Fatalf("unexpected latency stats: best=%d avg=%d", stats.BestLatencyMS, stats.AvgLatencyMS)
	}
}

func TestReportFailureHardBanVsTransientThreshold(t *testing.T) {
	mgr := NewManager(nil)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("http://198.51.100.10:8080\nhttp://198.51.100.11:8080", "http")

	kTransient := "http://198.51.100.10:8080"
	kHardBan := "http://198.51.100.11:8080"

	// Transient failures require 3 consecutive hits.
	mgr.ReportFailure(kTransient, false)
	mgr.ReportFailure(kTransient, false)
	if mgr.Stats().Quarantined != 0 {
		t.Fatalf("expected 0 quarantined after 2 transient failures, got %d", mgr.Stats().Quarantined)
	}
	mgr.ReportFailure(kTransient, false)
	if mgr.Stats().Quarantined != 1 {
		t.Fatalf("expected 1 quarantined after 3 transient failures, got %d", mgr.Stats().Quarantined)
	}

	// Hard bans quarantine after 2 consecutive hits.
	mgr.ReportFailure(kHardBan, true)
	if mgr.Stats().Quarantined != 1 {
		t.Fatalf("expected 1 quarantined after 1 hard ban, got %d", mgr.Stats().Quarantined)
	}
	mgr.ReportFailure(kHardBan, true)
	if mgr.Stats().Quarantined != 2 {
		t.Fatalf("expected 2 quarantined after 2 hard bans, got %d", mgr.Stats().Quarantined)
	}
}

func TestTargetAliveScopedPerPoolAndStripTrailingTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.1:8080:Indonesia\n198.51.100.2:3128:United States\n"))
	}))
	defer srv.Close()

	factory := func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("ok")),
				}, nil
			}),
		}, nil
	}

	mgr := NewManager(factory)
	fetched, rejected, _, err := mgr.FetchSources(context.Background(), []ProxySource{
		{Name: "tagged", URL: srv.URL, DefaultScheme: "http", Priority: 1, StripTrailingTag: true},
	})
	if err != nil || fetched != 2 || rejected != 0 {
		t.Fatalf("expected 2 tagged proxies parsed cleanly, got fetched=%d rejected=%d err=%v", fetched, rejected, err)
	}

	mgr.SetMode(model.ProxyModeGitHub)
	ghStats := mgr.HealthCheckWithTarget(context.Background(), []string{"http://127.0.0.1:1"}, 10, 60, time.Second, nil)
	if ghStats.TargetAlive != 60 {
		t.Fatalf("expected github TargetAlive=60, got %d", ghStats.TargetAlive)
	}

	// Switching to custom or direct must NEVER leak github's TargetAlive.
	mgr.SetMode(model.ProxyModeCustom)
	if cs := mgr.Stats(); cs.TargetAlive != 0 {
		t.Fatalf("custom pool leaked TargetAlive=%d", cs.TargetAlive)
	}
	mgr.SetMode(model.ProxyModeDirect)
	if ds := mgr.Stats(); ds.TargetAlive != 0 {
		t.Fatalf("direct mode leaked TargetAlive=%d", ds.TargetAlive)
	}
	// Switching back to github retains its pool's TargetAlive.
	mgr.SetMode(model.ProxyModeGitHub)
	if gs := mgr.Stats(); gs.TargetAlive != 60 {
		t.Fatalf("expected github pool TargetAlive=60 preserved, got %d", gs.TargetAlive)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
