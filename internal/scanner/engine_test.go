package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/fragment"
	"github.com/txsqlgit/tg-username-checker/internal/model"
	"github.com/txsqlgit/tg-username-checker/internal/proxies"
	"github.com/txsqlgit/tg-username-checker/internal/storage"
)

func newTestEnv(t *testing.T) (*storage.Store, *storage.Exporter, *proxies.Manager) {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "history.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	exporter, err := storage.NewExporter(filepath.Join(dir, "exports"))
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}

	mgr := proxies.NewManager(func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return &http.Client{Timeout: timeout}, nil
	})
	return store, exporter, mgr
}

func waitForIdle(t *testing.T, eng *Engine, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if eng.State() == model.ScanStateIdle {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("engine did not return to idle within %s (state=%s)", timeout, eng.State())
}

func availHTML(username string) string {
	return fmt.Sprintf(`<table><tr class="tm-row-selectable" data-username="@%s"><td class="tm-status-unavail">Unavailable</td></tr></table>`, username)
}

func takenHTML(username string) string {
	return fmt.Sprintf(`<div class="tm-section-header-status tm-status-taken">Taken</div><div data-username="@%s"></div>`, username)
}

func soldHTML() string {
	return `<div class="tm-section-header-status tm-status-unavail">Sold</div>`
}

func softBlockShellHTML() string {
	return `<html><body><header>Fragment Usernames Numbers Gifts Stars Premium Ads Connect Telegram Connect TON</header></body></html>`
}

func tmeEmptyHTML(username string) string {
	return fmt.Sprintf(`<html><head><meta name="robots" content="noindex, nofollow"></head><body><i class="tgme_icon_user"></i><div class="tgme_page_description">If you have Telegram, you can contact @%s right away.</div></body></html>`, username)
}

func tmeTakenHTML(title, extra string) string {
	return fmt.Sprintf(`<html><body><div class="tgme_page_title"><span>%s</span></div><div class="tgme_page_extra">%s</div></body></html>`, title, extra)
}

func newMockTmeServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/s/") {
				user := strings.TrimPrefix(r.URL.Path, "/s/")
				http.Redirect(w, r, "/"+user, http.StatusFound)
				return
			}
			user := strings.TrimPrefix(r.URL.Path, "/")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(tmeEmptyHTML(user)))
		}
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func newMockNFTServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestEngineRetry429NoDeadlock(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var attempts sync.Map
	var firstWave atomic.Int32
	allHit429 := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		v, _ := attempts.LoadOrStore(user, &atomic.Int32{})
		n := v.(*atomic.Int32).Add(1)
		if n == 1 {
			if firstWave.Add(1) == 30 {
				closeOnce.Do(func() { close(allHit429) })
			}
			// Wait briefly so all 30 workers hit 429 concurrently.
			select {
			case <-allHit429:
			case <-time.After(500 * time.Millisecond):
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("too many requests"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer srv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	baseGoroutines := runtime.NumGoroutine()
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        srv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 20 * time.Millisecond,
		ExportInterval: 50 * time.Millisecond,
	})

	users := make([]string, 30)
	for i := range users {
		users[i] = fmt.Sprintf("user%02da", i)
	}

	queued, skipped, invalid, err := eng.Start(model.ScanConfig{
		Usernames:   users,
		Concurrency: 30,
		JitterMinMS: 0,
		JitterMaxMS: 0,
		MaxRetries:  2,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if queued != 30 || skipped != 0 || invalid != 0 {
		t.Fatalf("unexpected start counts: queued=%d skipped=%d invalid=%d", queued, skipped, invalid)
	}

	waitForIdle(t, eng, 10*time.Second)

	stats := eng.Stats()
	if stats.Processed != 30 || stats.Available != 30 || stats.RateLimited != 0 {
		t.Fatalf("unexpected stats after retry: %+v", stats)
	}

	all, err := store.GetAll(context.Background())
	if err != nil {
		t.Fatalf("get all: %v", err)
	}
	if len(all) != 30 {
		t.Fatalf("expected 30 rows in SQLite, got %d", len(all))
	}

	txtBytes, err := os.ReadFile(filepath.Join(exporter.Dir(), "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(txtBytes)), "\n")
	if len(lines) != 30 {
		t.Fatalf("expected 30 lines in available.txt, got %d", len(lines))
	}

	// Allow HTTP transport goroutines a moment to settle.
	time.Sleep(50 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+10 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

func TestEngineStopWhilePausedAndMidScan(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(15 * time.Millisecond)
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer srv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        srv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Second,
	})

	users := make([]string, 40)
	for i := range users {
		users[i] = fmt.Sprintf("pause%02da", i)
	}

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   users,
		Concurrency: 4,
		JitterMinMS: 50,
		JitterMaxMS: 100,
		MaxRetries:  2,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}

	time.Sleep(30 * time.Millisecond)
	if st := eng.Pause(); st != model.ScanStatePaused {
		t.Fatalf("expected paused, got %s", st)
	}

	done := make(chan model.ScanState, 1)
	go func() {
		done <- eng.Stop()
	}()

	select {
	case st := <-done:
		if st != model.ScanStateIdle {
			t.Fatalf("expected idle after stop, got %s", st)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() deadlocked while paused")
	}

	// Second scan stopped while actively running mid-scan (including retry sleep).
	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   users,
		Concurrency: 4,
		JitterMinMS: 200,
		JitterMaxMS: 400,
		MaxRetries:  3,
	}); err != nil {
		t.Fatalf("second start: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if st := eng.Stop(); st != model.ScanStateIdle {
		t.Fatalf("expected idle after mid-scan stop, got %s", st)
	}
}

func TestEngineRescanUpdatesSQLiteStatsAndExports(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var mu sync.Mutex
	responses := map[string]string{
		"alpha1": takenHTML("alpha1"),
		"beta22": availHTML("beta22"),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		mu.Lock()
		body := responses[user]
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	eng := NewEngine(Options{
		Store:      store,
		Exporter:   exporter,
		ProxyMgr:   mgr,
		BaseURL:    srv.URL,
		TmeBaseURL: tmeSrv.URL,
		NFTBaseURL: nftSrv.URL,
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"alpha1", "beta22"},
		Concurrency: 2,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	st := eng.Stats()
	if st.Taken != 1 || st.Available != 1 || st.Processed != 2 {
		t.Fatalf("initial stats mismatch: %+v", st)
	}

	// Flip alpha1: TAKEN -> AVAILABLE
	mu.Lock()
	responses["alpha1"] = availHTML("alpha1")
	mu.Unlock()

	res, err := eng.Rescan(context.Background(), "alpha1", false)
	if err != nil {
		t.Fatalf("rescan alpha1: %v", err)
	}
	if res.Status != model.StatusAvailable {
		t.Fatalf("expected alpha1 AVAILABLE, got %s", res.Status)
	}

	st = eng.Stats()
	if st.Taken != 0 || st.Available != 2 || st.Processed != 2 {
		t.Fatalf("stats after alpha1 rescan mismatch: %+v", st)
	}

	stored, err := store.GetByUsername(context.Background(), "alpha1")
	if err != nil || stored == nil || stored.Status != model.StatusAvailable {
		t.Fatalf("sqlite alpha1 mismatch: res=%+v err=%v", stored, err)
	}

	txt, err := os.ReadFile(filepath.Join(exporter.Dir(), "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	if string(txt) != "alpha1\nbeta22\n" {
		t.Fatalf("unexpected available.txt: %q", string(txt))
	}

	// Flip beta22: AVAILABLE -> SOLD
	mu.Lock()
	responses["beta22"] = soldHTML()
	mu.Unlock()

	res2, err := eng.Rescan(context.Background(), "beta22", false)
	if err != nil {
		t.Fatalf("rescan beta22: %v", err)
	}
	if res2.Status != model.StatusSold {
		t.Fatalf("expected beta22 SOLD, got %s", res2.Status)
	}

	st = eng.Stats()
	if st.Available != 1 || st.Sold != 1 || st.Processed != 2 {
		t.Fatalf("stats after beta22 rescan mismatch: %+v", st)
	}

	txt, err = os.ReadFile(filepath.Join(exporter.Dir(), "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	if string(txt) != "alpha1\n" {
		t.Fatalf("expected only alpha1 in available.txt, got %q", string(txt))
	}

	csvBytes, err := os.ReadFile(filepath.Join(exporter.Dir(), "results.csv"))
	if err != nil || !strings.Contains(string(csvBytes), "beta22,SOLD") {
		t.Fatalf("results.csv not updated on rescan: err=%v body=%s", err, string(csvBytes))
	}
	jsonBytes, err := os.ReadFile(filepath.Join(exporter.Dir(), "results.json"))
	if err != nil || !strings.Contains(string(jsonBytes), `"SOLD"`) {
		t.Fatalf("results.json not updated on rescan: err=%v body=%s", err, string(jsonBytes))
	}
}

func TestEngineInvalidAndSkipChecked(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer srv.Close()

	if err := store.Upsert(context.Background(), model.CheckResult{
		Username:  "already1",
		Status:    model.StatusTaken,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}, "seed"); err != nil {
		t.Fatalf("seed upsert: %v", err)
	}

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	eng := NewEngine(Options{
		Store:      store,
		Exporter:   exporter,
		ProxyMgr:   mgr,
		BaseURL:    srv.URL,
		TmeBaseURL: tmeSrv.URL,
		NFTBaseURL: nftSrv.URL,
	})

	queued, skipped, invalid, err := eng.Start(model.ScanConfig{
		UsernamesText: "@1badname\nfoo__bar\nabcd\nalready1\nvalidname1",
		Include4Char:  false,
		SkipChecked:   true,
		Concurrency:   2,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if queued != 1 || skipped != 1 || invalid != 3 {
		t.Fatalf("unexpected counts: queued=%d skipped=%d invalid=%d", queued, skipped, invalid)
	}

	waitForIdle(t, eng, 5*time.Second)

	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 HTTP request (only validname1), got %d", hits.Load())
	}

	st := eng.Stats()
	if st.Invalid != 3 || st.Available != 1 || st.Processed != 4 || st.Total != 4 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestEngineProxyMaskingAndQuarantine(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	parsed, rejected, dups := mgr.LoadCustom("http://alice:supersecret@203.0.113.10:8080\nhttp://bob:otherpass@203.0.113.11:8080", "http")
	if parsed != 2 || rejected != 0 || dups != 0 {
		t.Fatalf("load custom: parsed=%d rejected=%d dups=%d", parsed, rejected, dups)
	}
	mgr.SetMode(model.ProxyModeCustom)

	var mu sync.Mutex
	var seenProxies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n := len(seenProxies)
		seenProxies = append(seenProxies, r.URL.Path)
		mu.Unlock()
		if n < 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer srv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	var logs []string
	var logMu sync.Mutex
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        srv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 10 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
		Callbacks: Callbacks{
			OnLog: func(entry model.LogEntry) {
				logMu.Lock()
				logs = append(logs, entry.Msg)
				logMu.Unlock()
			},
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"proxytst1"},
		Concurrency: 1,
		MaxRetries:  3,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	res, err := store.GetByUsername(context.Background(), "proxytst1")
	if err != nil || res == nil {
		t.Fatalf("get proxytst1: res=%+v err=%v", res, err)
	}
	if strings.Contains(res.ProxyUsed, "supersecret") || strings.Contains(res.ProxyUsed, "otherpass") {
		t.Fatalf("proxy password leaked into ProxyUsed: %q", res.ProxyUsed)
	}
	if !strings.Contains(res.ProxyUsed, "***@") {
		t.Fatalf("expected masked ProxyUsed, got %q", res.ProxyUsed)
	}

	logMu.Lock()
	joined := strings.Join(logs, "\n")
	logMu.Unlock()
	if strings.Contains(joined, "supersecret") || strings.Contains(joined, "otherpass") {
		t.Fatalf("proxy password leaked into logs: %s", joined)
	}
}

func TestEngineNoDirectFallbackWhenProxyPoolExhausted(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	// Case 1: custom mode with empty proxy pool must never dial direct.
	mgr.SetMode(model.ProxyModeCustom)
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        srv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"nodirect1"},
		Concurrency: 2,
		MaxRetries:  2,
	}); err != nil {
		t.Fatalf("start empty pool: %v", err)
	}
	waitForIdle(t, eng, 3*time.Second)

	if hits.Load() != 0 {
		t.Fatalf("expected 0 direct hits with empty custom pool, got %d", hits.Load())
	}
	res, err := store.GetByUsername(context.Background(), "nodirect1")
	if err != nil || res == nil || res.Status != model.StatusError || !strings.Contains(res.Details, "Kill Switch") {
		t.Fatalf("unexpected empty-pool result: res=%+v err=%v", res, err)
	}

	rescanRes, err := eng.Rescan(context.Background(), "nodirect1", false)
	if err != nil || rescanRes.Status != model.StatusError || hits.Load() != 0 {
		t.Fatalf("rescan leaked direct hit or wrong status: res=%+v hits=%d err=%v", rescanRes, hits.Load(), err)
	}

	// Case 2: 1 proxy gets quarantined after 2x 429; subsequent request hits server 0 more times.
	parsed, _, _ := mgr.LoadCustom("http://203.0.113.99:8080", "http")
	if parsed != 1 {
		t.Fatalf("expected 1 loaded proxy, got %d", parsed)
	}

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"exhaust1"},
		Concurrency: 1,
		MaxRetries:  4,
	}); err != nil {
		t.Fatalf("start single proxy: %v", err)
	}
	waitForIdle(t, eng, 3*time.Second)

	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 hits before quarantine stopped further requests, got %d", hits.Load())
	}
	res2, err := store.GetByUsername(context.Background(), "exhaust1")
	if err != nil || res2 == nil || res2.Status != model.StatusError || !strings.Contains(res2.Details, "Kill Switch") {
		t.Fatalf("unexpected quarantined result: res=%+v err=%v", res2, err)
	}

	// Rescan after quarantine must also hit 0 times.
	rescanRes2, err := eng.Rescan(context.Background(), "exhaust1", false)
	if err != nil || rescanRes2.Status != model.StatusError || hits.Load() != 2 {
		t.Fatalf("rescan after quarantine leaked direct hit: res=%+v hits=%d err=%v", rescanRes2, hits.Load(), err)
	}
}

func TestEngineKillSwitchWithRealHTTPProxy(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var proxyHits atomic.Int32
	var directHits atomic.Int32
	var proxyForce429 atomic.Bool

	// Mock Fragment target server distinguishes proxy-forwarded traffic via X-Mock-Proxy header.
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Mock-Proxy") == "yes" {
			proxyHits.Add(1)
		} else {
			directHits.Add(1)
		}
		if proxyForce429.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer targetSrv.Close()

	// Real local HTTP forward proxy injecting X-Mock-Proxy: yes.
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), nil)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Set("X-Mock-Proxy", "yes")
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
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
	defer proxySrv.Close()

	pu, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	proxyHost, proxyPortStr, err := net.SplitHostPort(pu.Host)
	if err != nil {
		t.Fatalf("split proxy host:port: %v", err)
	}
	proxyPort, err := strconv.Atoi(proxyPortStr)
	if err != nil {
		t.Fatalf("parse proxy port: %v", err)
	}

	// Keep SSRF rules untouched in proxies.Manager by loading a public placeholder IP,
	// while routing the real fragment.NewHTTPClient socket to the local mock proxy.
	parsed, _, _ := mgr.LoadCustom("http://203.0.113.55:8080", "http")
	if parsed != 1 {
		t.Fatalf("expected 1 loaded proxy, got %d", parsed)
	}
	mgr.SetMode(model.ProxyModeCustom)

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)
	var logMu sync.Mutex
	var logs []model.LogEntry
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        targetSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			if p == nil {
				t.Error("ClientFactory called with nil proxy in custom mode!")
				return nil, fmt.Errorf("unexpected nil proxy")
			}
			return fragment.NewHTTPClient(&model.ProxyEntry{
				Scheme: "http",
				Host:   proxyHost,
				Port:   proxyPort,
			}, timeout)
		},
		Callbacks: Callbacks{
			OnLog: func(entry model.LogEntry) {
				logMu.Lock()
				logs = append(logs, entry)
				logMu.Unlock()
			},
		},
	})

	// 1. Working proxy: all 3 usernames traverse the proxy, zero direct hits.
	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"proxya1", "proxyb2", "proxyc3"},
		Concurrency: 2,
		MaxRetries:  2,
	}); err != nil {
		t.Fatalf("start working proxy scan: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	if proxyHits.Load() != 3 || directHits.Load() != 0 {
		t.Fatalf("working proxy mismatch: proxyHits=%d directHits=%d", proxyHits.Load(), directHits.Load())
	}
	st := eng.Stats()
	if st.Available != 3 || st.Processed != 3 {
		t.Fatalf("expected 3 AVAILABLE, got %+v", st)
	}

	// 2. Proxy returns 429 twice -> quarantined -> Kill Switch trips, halts remaining queued jobs, zero direct hits.
	proxyHits.Store(0)
	directHits.Store(0)
	proxyForce429.Store(true)

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"ksone1", "kstwo2", "ksthree3", "ksfour4", "ksfive5"},
		Concurrency: 1,
		MaxRetries:  4,
	}); err != nil {
		t.Fatalf("start kill-switch scan: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	if proxyHits.Load() != 2 {
		t.Fatalf("expected exactly 2 proxied hits before quarantine, got %d", proxyHits.Load())
	}
	if directHits.Load() != 0 {
		t.Fatalf("DIRECT IP LEAK: directHits=%d", directHits.Load())
	}
	ksStats := eng.Stats()
	if ksStats.Error != 1 || ksStats.Processed != 1 {
		t.Fatalf("expected scan to halt immediately with 1 Kill Switch error, got %+v", ksStats)
	}

	logMu.Lock()
	foundKSLog := false
	for _, entry := range logs {
		if entry.Level == "ERROR" && strings.Contains(entry.Msg, "Kill Switch сработал") {
			foundKSLog = true
			break
		}
	}
	logMu.Unlock()
	if !foundKSLog {
		t.Fatalf("expected ERROR log with Kill Switch message, got %+v", logs)
	}

	// Subsequent Rescan must also refuse direct access and report Kill Switch.
	rescanRes, err := eng.Rescan(context.Background(), "afterks1", false)
	if err != nil {
		t.Fatalf("rescan error: %v", err)
	}
	if rescanRes.Status != model.StatusError || !strings.Contains(rescanRes.Details, "Kill Switch") {
		t.Fatalf("unexpected rescan after kill switch: %+v", rescanRes)
	}
	if proxyHits.Load() != 2 || directHits.Load() != 0 {
		t.Fatalf("rescan leaked request: proxyHits=%d directHits=%d", proxyHits.Load(), directHits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEngineSoftBlockRetryAndTmeCrossVerification(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	// Load 2 proxies: proxy1 always returns Fragment empty-shell soft-block, proxy2 is healthy.
	parsed, _, _ := mgr.LoadCustom("http://203.0.113.10:8080\nhttp://203.0.113.11:8080", "http")
	if parsed != 2 {
		t.Fatalf("expected 2 proxies, got %d", parsed)
	}
	mgr.SetMode(model.ProxyModeCustom)

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		if r.Header.Get("X-Test-Proxy") == "proxy1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(softBlockShellHTML()))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer fragSrv.Close()

	// t.me returns TAKEN for "ibiza", EMPTY for others, and 302 -> /{u} on /s/{u}.
	tmeSrv := newMockTmeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s/") {
			user := strings.TrimPrefix(r.URL.Path, "/s/")
			http.Redirect(w, r, "/"+user, http.StatusFound)
			return
		}
		user := strings.TrimPrefix(r.URL.Path, "/")
		w.WriteHeader(http.StatusOK)
		if user == "ibiza" {
			_, _ = w.Write([]byte(tmeTakenHTML("Ibiza", "2 members")))
			return
		}
		_, _ = w.Write([]byte(tmeEmptyHTML(user)))
	})
	nftSrv := newMockNFTServer(t, nil)

	var proxy1Calls atomic.Int32
	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			tag := "proxy2"
			if p != nil && p.Host == "203.0.113.10" {
				tag = "proxy1"
			}
			return &http.Client{
				Timeout: timeout,
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					clone := req.Clone(req.Context())
					clone.Header.Set("X-Test-Proxy", tag)
					if tag == "proxy1" {
						proxy1Calls.Add(1)
					}
					return http.DefaultTransport.RoundTrip(clone)
				}),
			}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"ibiza", "realfree1", "realfree2"},
		Concurrency: 1,
		MaxRetries:  4,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	ibiza, err := store.GetByUsername(context.Background(), "ibiza")
	if err != nil || ibiza == nil {
		t.Fatalf("get ibiza: res=%+v err=%v", ibiza, err)
	}
	if ibiza.Status != model.StatusTaken || !strings.Contains(ibiza.Details, "Ibiza") {
		t.Fatalf("expected ibiza TAKEN with t.me summary, got %+v", ibiza)
	}

	free, err := store.GetByUsername(context.Background(), "realfree1")
	if err != nil || free == nil {
		t.Fatalf("get realfree1: res=%+v err=%v", free, err)
	}
	if free.Status != model.StatusAvailable || !strings.Contains(free.Details, "t.me:") {
		t.Fatalf("expected realfree1 AVAILABLE with t.me details, got %+v", free)
	}

	// ibiza must NOT appear in available.txt!
	txt, err := os.ReadFile(filepath.Join(exporter.Dir(), "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	if string(txt) != "realfree1\nrealfree2\n" {
		t.Fatalf("expected only realfree1 & realfree2 in available.txt, got %q", string(txt))
	}

	// Soft-blocked proxy1 must be quarantined after 2 consecutive soft rate-limit responses.
	ps := mgr.Stats()
	if ps.Quarantined != 1 {
		t.Fatalf("expected 1 quarantined proxy after 2 soft-block shells, got %+v (proxy1Calls=%d)", ps, proxy1Calls.Load())
	}
}

func TestEngineStage2FailClosedRetryAndQuarantine(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	parsed, _, _ := mgr.LoadCustom("http://203.0.113.20:8080\nhttp://203.0.113.21:8080", "http")
	if parsed != 2 {
		t.Fatalf("expected 2 proxies, got %d", parsed)
	}
	mgr.SetMode(model.ProxyModeCustom)

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer fragSrv.Close()

	// proxy1 fails Stage 2 t.me with 429; proxy2 returns a clean empty t.me profile.
	tmeSrv := newMockTmeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s/") {
			user := strings.TrimPrefix(r.URL.Path, "/s/")
			http.Redirect(w, r, "/"+user, http.StatusFound)
			return
		}
		if r.Header.Get("X-Test-Proxy") == "proxy1" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		user := strings.TrimPrefix(r.URL.Path, "/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(tmeEmptyHTML(user)))
	})
	nftSrv := newMockNFTServer(t, nil)

	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			tag := "proxy2"
			if p != nil && p.Host == "203.0.113.20" {
				tag = "proxy1"
			}
			return &http.Client{
				Timeout: timeout,
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					clone := req.Clone(req.Context())
					clone.Header.Set("X-Test-Proxy", tag)
					return http.DefaultTransport.RoundTrip(clone)
				}),
			}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"stage2a", "stage2b", "stage2c"},
		Concurrency: 1,
		MaxRetries:  4,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	st := eng.Stats()
	if st.Available != 3 || st.Processed != 3 {
		t.Fatalf("expected all 3 to retry onto healthy proxy2 and pass 4/4, got %+v", st)
	}
	if ps := mgr.Stats(); ps.Quarantined != 1 {
		t.Fatalf("expected failing Stage 2 proxy1 quarantined, got %+v", ps)
	}
	// Captive-portal 200 HTML on t.me must fail closed as UNKNOWN, never AVAILABLE.
	tmeCaptive := newMockTmeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>WiFi Login</body></html>"))
	})
	eng.SetTmeBaseURL(tmeCaptive.URL)
	capRes, err := eng.Rescan(context.Background(), "captive1", false)
	if err != nil {
		t.Fatalf("rescan captive1: %v", err)
	}
	if capRes.Status == model.StatusAvailable || capRes.Status != model.StatusUnknown {
		t.Fatalf("expected captive portal Stage 2 to fail closed as UNKNOWN, got %+v", capRes)
	}
}

func TestEngineStage3ChannelPreviewAndStage4NFT(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML(user)))
	}))
	defer fragSrv.Close()

	tmeSrv := newMockTmeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s/") {
			user := strings.TrimPrefix(r.URL.Path, "/s/")
			switch user {
			case "chanuser1":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<div class="tgme_channel_info">public channel</div>`))
				return
			case "hijack1":
				http.Redirect(w, r, "https://evil.example/login", http.StatusFound)
				return
			default:
				http.Redirect(w, r, "/"+user, http.StatusFound)
				return
			}
		}
		user := strings.TrimPrefix(r.URL.Path, "/")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(tmeEmptyHTML(user)))
	})

	nftSrv := newMockNFTServer(t, func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/username/"), ".json")
		switch name {
		case "minted1":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"name":"@minted1","image":"https://nft.fragment.com/username/minted1.png"}`))
		case "junknft1":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>not json</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"chanuser1", "hijack1", "minted1", "junknft1", "cleanfour1"},
		Concurrency: 2,
		MaxRetries:  0,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	expect := map[string]model.Status{
		"chanuser1":  model.StatusTaken,
		"hijack1":    model.StatusError,
		"minted1":    model.StatusSold,
		"junknft1":   model.StatusUnknown,
		"cleanfour1": model.StatusAvailable,
	}
	for user, want := range expect {
		got, err := store.GetByUsername(context.Background(), user)
		if err != nil || got == nil || got.Status != want {
			t.Fatalf("user %s: want %s, got %+v (err=%v)", user, want, got, err)
		}
		if user == "cleanfour1" && !strings.Contains(got.Details, "Проверено 4 этапа") {
			t.Fatalf("expected 4-stage details for cleanfour1, got %q", got.Details)
		}
	}

	txt, err := os.ReadFile(filepath.Join(exporter.Dir(), "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	if string(txt) != "cleanfour1\n" {
		t.Fatalf("expected only cleanfour1 in available.txt, got %q", string(txt))
	}
}

func TestEngineStandaloneBannedNonRetryable(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	parsed, _, _ := mgr.LoadCustom("http://203.0.113.30:8080", "http")
	if parsed != 1 {
		t.Fatalf("expected 1 proxy, got %d", parsed)
	}
	mgr.SetMode(model.ProxyModeCustom)

	var fragCalls atomic.Int32
	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fragCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<div class="tm-section-header-status tm-status-banned">BANNED</div>`))
	}))
	defer fragSrv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)

	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"bannedname1"},
		Concurrency: 1,
		MaxRetries:  3,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	if fragCalls.Load() != 1 {
		t.Fatalf("standalone BANNED must not retry; expected 1 call, got %d", fragCalls.Load())
	}
	res, err := store.GetByUsername(context.Background(), "bannedname1")
	if err != nil || res == nil || res.Status != model.StatusBlocked {
		t.Fatalf("expected BLOCKED for bannedname1, got %+v (err=%v)", res, err)
	}
	if ps := mgr.Stats(); ps.Quarantined != 0 {
		t.Fatalf("standalone BANNED must not quarantine healthy proxy, got %+v", ps)
	}
}

func TestEngineKillSwitchAcrossAllFourStages(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)

	var fragHits, tmeHits, chanHits, nftHits atomic.Int32
	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fragHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML("never1")))
	}))
	defer fragSrv.Close()
	tmeSrv := newMockTmeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s/") {
			chanHits.Add(1)
		} else {
			tmeHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	})
	nftSrv := newMockNFTServer(t, func(w http.ResponseWriter, r *http.Request) {
		nftHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	})

	mgr.SetMode(model.ProxyModeCustom)
	eng := NewEngine(Options{
		Store:      store,
		Exporter:   exporter,
		ProxyMgr:   mgr,
		BaseURL:    fragSrv.URL,
		TmeBaseURL: tmeSrv.URL,
		NFTBaseURL: nftSrv.URL,
	})

	res, err := eng.Rescan(context.Background(), "never1", false)
	if err != nil || res.Status != model.StatusError || !strings.Contains(res.Details, "Kill Switch") {
		t.Fatalf("expected Kill Switch error, got %+v (err=%v)", res, err)
	}
	if fragHits.Load()+tmeHits.Load()+chanHits.Load()+nftHits.Load() != 0 {
		t.Fatalf("DIRECT LEAK: frag=%d tme=%d chan=%d nft=%d", fragHits.Load(), tmeHits.Load(), chanHits.Load(), nftHits.Load())
	}
}

func TestEngineReservedHandleNoRetryNoQuarantine(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("http://198.51.100.77:8080", "http")

	var fragCalls atomic.Int32
	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fragCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(availHTML("admin")))
	}))
	defer fragSrv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)

	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"admin"},
		Concurrency: 1,
		MaxRetries:  3,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	if fragCalls.Load() != 1 {
		t.Fatalf("reserved handle must not retry; expected 1 call, got %d", fragCalls.Load())
	}
	res, err := store.GetByUsername(context.Background(), "admin")
	if err != nil || res == nil || res.Status != model.StatusBlocked || !fragment.IsTelegramReservedDetails(res.Details) {
		t.Fatalf("expected BLOCKED (reserved) for admin, got %+v (err=%v)", res, err)
	}
	if ps := mgr.Stats(); ps.Quarantined != 0 {
		t.Fatalf("reserved handle must not quarantine healthy proxy, got %+v", ps)
	}
}

func TestEngineStage5To7OraclePerProxySession(t *testing.T) {
	store, exporter, mgr := newTestEnv(t)
	mgr.SetMode(model.ProxyModeCustom)
	mgr.LoadCustom("http://198.51.100.88:8080", "http")

	var bootHits, sliceHits, cloudHits atomic.Int32
	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stars/buy":
			bootHits.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "stel_ssid", Value: "engine_ssid_1234", Path: "/"})
			_, _ = w.Write([]byte(`"apiUrl":"\/api?hash=11223344aabbccdd"`))
		case "/api":
			if r.Header.Get("Cookie") != "stel_ssid=engine_ssid_1234" {
				_, _ = w.Write([]byte(`{"error":"Bad request"}`))
				return
			}
			_ = r.ParseForm()
			switch r.FormValue("method") {
			case "searchStarsRecipient":
				if r.FormValue("query") == "hiddenuser1" {
					_, _ = w.Write([]byte(`{"ok":true,"found":{"name":"Hidden User","recipient":"r1"}}`))
					return
				}
				_, _ = w.Write([]byte(`{"error":"No Telegram users found."}`))
			case "getOwnersHistory":
				if r.FormValue("username") == "sliceghost1" {
					sliceHits.Add(1)
					_, _ = w.Write([]byte(`{"error":"Auction invalid"}`))
					return
				}
				_, _ = w.Write([]byte(`{"error":"Auction not found"}`))
			case "initOfferRequest":
				if r.FormValue("username") == "cloudghost1" {
					cloudHits.Add(1)
					_, _ = w.Write([]byte(`{"error":"Username invalid"}`))
					return
				}
				_, _ = w.Write([]byte(`{"error":"You can&#39;t make an offer for this username at the moment."}`))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			u := strings.TrimPrefix(r.URL.Path, "/username/")
			_, _ = w.Write([]byte(availHTML(u)))
		}
	}))
	defer fragSrv.Close()

	tmeSrv := newMockTmeServer(t, nil)
	nftSrv := newMockNFTServer(t, nil)

	eng := NewEngine(Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       mgr,
		BaseURL:        fragSrv.URL,
		TmeBaseURL:     tmeSrv.URL,
		NFTBaseURL:     nftSrv.URL,
		PeerBaseURL:    fragSrv.URL,
		RetryBaseDelay: 5 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
	})

	if _, _, _, err := eng.Start(model.ScanConfig{
		Usernames:   []string{"hiddenuser1", "sliceghost1", "cloudghost1", "trulyfree99"},
		Concurrency: 1,
		MaxRetries:  2,
	}); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitForIdle(t, eng, 5*time.Second)

	rHidden, err := store.GetByUsername(context.Background(), "hiddenuser1")
	if err != nil || rHidden == nil || rHidden.Status != model.StatusTaken || !strings.Contains(rHidden.Details, "Hidden User") {
		t.Fatalf("expected TAKEN via Stage 5 for hiddenuser1, got %+v (err=%v)", rHidden, err)
	}
	rSlice, err := store.GetByUsername(context.Background(), "sliceghost1")
	if err != nil || rSlice == nil || rSlice.Status != model.StatusBlocked || !fragment.IsFragmentOracleBlockedDetails(rSlice.Details) {
		t.Fatalf("expected BLOCKED (Stage 6 oracle) for sliceghost1, got %+v (err=%v)", rSlice, err)
	}
	rCloud, err := store.GetByUsername(context.Background(), "cloudghost1")
	if err != nil || rCloud == nil || rCloud.Status != model.StatusBlocked || !fragment.IsFragmentOracleBlockedDetails(rCloud.Details) {
		t.Fatalf("expected BLOCKED (Stage 7 oracle) for cloudghost1, got %+v (err=%v)", rCloud, err)
	}
	rFree, err := store.GetByUsername(context.Background(), "trulyfree99")
	if err != nil || rFree == nil || rFree.Status != model.StatusAvailable || !strings.Contains(rFree.Details, "Проверено 7 этапов") {
		t.Fatalf("expected AVAILABLE (7 stages) for trulyfree99, got %+v (err=%v)", rFree, err)
	}
	if sliceHits.Load() != 1 || cloudHits.Load() != 1 {
		t.Fatalf("Stage 6/7 oracle blocks must not retry: sliceHits=%d cloudHits=%d", sliceHits.Load(), cloudHits.Load())
	}
	if ps := mgr.Stats(); ps.Quarantined != 0 {
		t.Fatalf("Stage 6/7 oracle blocks must not quarantine healthy proxy, got %+v", ps)
	}
	if bootHits.Load() != 1 {
		t.Fatalf("expected single cached PeerSession bootstrap across all 4 usernames on same proxy, got %d", bootHits.Load())
	}
}
