package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pinecone889/tg-username-checker/internal/model"
	"github.com/pinecone889/tg-username-checker/internal/proxies"
	"github.com/pinecone889/tg-username-checker/internal/scanner"
	"github.com/pinecone889/tg-username-checker/internal/storage"
)

func setupTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *Server, *storage.Store, *storage.Exporter) {
	t.Helper()
	fragSrv := httptest.NewServer(handler)
	t.Cleanup(fragSrv.Close)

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

	proxyMgr := proxies.NewManager(func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
		return &http.Client{Timeout: timeout}, nil
	})
	hub := NewSSEHub()
	t.Cleanup(hub.Close)

	eng := scanner.NewEngine(scanner.Options{
		Store:          store,
		Exporter:       exporter,
		ProxyMgr:       proxyMgr,
		BaseURL:        fragSrv.URL,
		RetryBaseDelay: 10 * time.Millisecond,
		ClientFactory: func(p *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
			return &http.Client{Timeout: timeout}, nil
		},
		Callbacks: scanner.Callbacks{
			OnResult:     func(r model.CheckResult) { hub.Broadcast("result", r) },
			OnStats:      func(s model.ScanStats) { hub.Broadcast("stats", s) },
			OnProxyStats: func(p model.ProxyStats) { hub.Broadcast("proxy_stats", p) },
			OnLog:        func(l model.LogEntry) { hub.Broadcast("log", l) },
		},
	})

	cs := false
	srv := New(Options{
		Store:         store,
		Exporter:      exporter,
		ProxyMgr:      proxyMgr,
		Engine:        eng,
		Hub:           hub,
		ProxyCheckURL: fragSrv.URL,
		Codespaces:    &cs,
	})

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv, store, exporter
}

func TestHealthIndexAndErrors(t *testing.T) {
	ts, _, _, _ := setupTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// GET /
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing referrer-policy header")
	}
	if strings.Contains(strings.ToLower(string(body)), `<script src="http`) {
		t.Fatalf("index.html contains external script CDN")
	}

	// GET /api/health
	resp, err = http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || health["status"] != "ok" || health["state"] != "idle" {
		t.Fatalf("unexpected health: status=%d body=%+v", resp.StatusCode, health)
	}

	// Unknown route -> 404
	resp, err = http.Get(ts.URL + "/nonexistent")
	if err != nil {
		t.Fatalf("GET /nonexistent: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}

	// Wrong method -> 405
	resp, err = http.Post(ts.URL+"/api/health", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}

	// Invalid JSON -> 400
	resp, err = http.Post(ts.URL+"/api/generate", "application/json", strings.NewReader("{bad"))
	if err != nil {
		t.Fatalf("POST invalid json: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestGenerateAndProxiesAPI(t *testing.T) {
	ts, _, _, _ := setupTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// POST /api/generate
	resp, err := http.Post(ts.URL+"/api/generate", "application/json", strings.NewReader(`{"min_len":5,"max_len":6,"count":10,"style":"cv"}`))
	if err != nil {
		t.Fatalf("POST /api/generate: %v", err)
	}
	var gen struct {
		Usernames []string `json:"usernames"`
		Generated int      `json:"generated"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&gen)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || gen.Generated != 10 || len(gen.Usernames) != 10 {
		t.Fatalf("unexpected generate response: status=%d body=%+v", resp.StatusCode, gen)
	}

	// POST /api/proxies/load (JSON)
	loadBody := `{"text":"http://user:s3cr3t@198.51.100.10:8080\n127.0.0.1:8080\nlocalhost:3128\n203.0.113.5:3128","default_scheme":"http"}`
	resp, err = http.Post(ts.URL+"/api/proxies/load", "application/json", strings.NewReader(loadBody))
	if err != nil {
		t.Fatalf("POST /api/proxies/load json: %v", err)
	}
	rawLoad, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxies load json status=%d body=%s", resp.StatusCode, string(rawLoad))
	}
	if strings.Contains(string(rawLoad), "s3cr3t") {
		t.Fatalf("proxy password leaked in API response: %s", string(rawLoad))
	}
	var loadResp struct {
		Parsed     int              `json:"parsed"`
		Rejected   int              `json:"rejected"`
		Duplicates int              `json:"duplicates"`
		ProxyStats model.ProxyStats `json:"proxy_stats"`
	}
	_ = json.Unmarshal(rawLoad, &loadResp)
	if loadResp.Parsed != 2 || loadResp.Rejected != 2 {
		t.Fatalf("unexpected proxy load counts: %+v", loadResp)
	}
	if loadResp.ProxyStats.Mode != model.ProxyModeCustom || loadResp.ProxyStats.Total != 2 || len(loadResp.ProxyStats.Sample) != 2 {
		t.Fatalf("expected auto-switch to custom mode with populated sample, got %+v", loadResp.ProxyStats)
	}

	// POST /api/proxies/load (multipart/form-data)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("default_scheme", "socks5")
	fw, _ := mw.CreateFormFile("file", "proxies.txt")
	_, _ = fw.Write([]byte("198.51.100.20:1080\n198.51.100.21:1080\n"))
	_ = mw.Close()

	resp, err = http.Post(ts.URL+"/api/proxies/load", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatalf("POST /api/proxies/load multipart: %v", err)
	}
	var mpResp struct {
		Parsed int `json:"parsed"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&mpResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || mpResp.Parsed != 2 {
		t.Fatalf("unexpected multipart load response: status=%d parsed=%d", resp.StatusCode, mpResp.Parsed)
	}

	// POST /api/proxies/mode
	resp, err = http.Post(ts.URL+"/api/proxies/mode", "application/json", strings.NewReader(`{"mode":"custom"}`))
	if err != nil {
		t.Fatalf("POST /api/proxies/mode: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxies mode status=%d", resp.StatusCode)
	}

	// GET /api/proxies/status
	resp, err = http.Get(ts.URL + "/api/proxies/status")
	if err != nil {
		t.Fatalf("GET /api/proxies/status: %v", err)
	}
	var ps model.ProxyStats
	_ = json.NewDecoder(resp.Body).Decode(&ps)
	resp.Body.Close()
	if ps.Mode != model.ProxyModeCustom || ps.Total != 2 {
		t.Fatalf("unexpected proxy stats: %+v", ps)
	}
}

func TestScanRescanResultsAndExports(t *testing.T) {
	ts, srv, _, _ := setupTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		user := strings.TrimPrefix(r.URL.Path, "/username/")
		w.WriteHeader(http.StatusOK)
		if user == "freeone1" {
			_, _ = w.Write([]byte(`<tr data-username="@freeone1"><td class="tm-status-unavail">Unavailable</td></tr>`))
			return
		}
		_, _ = w.Write([]byte(`<div class="tm-section-header-status tm-status-taken">Taken</div>`))
	})

	// Start scan
	startPayload := `{"usernames_text":"freeone1\ntakenone1","concurrency":2,"jitter_min_ms":0,"jitter_max_ms":0,"max_retries":0}`
	resp, err := http.Post(ts.URL+"/api/scan/start", "application/json", strings.NewReader(startPayload))
	if err != nil {
		t.Fatalf("POST /api/scan/start: %v", err)
	}
	var startResp struct {
		Started bool `json:"started"`
		Queued  int  `json:"queued"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&startResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !startResp.Started || startResp.Queued != 2 {
		t.Fatalf("unexpected start resp: status=%d body=%+v", resp.StatusCode, startResp)
	}

	// Wait until idle
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && srv.engineState() != model.ScanStateIdle {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.engineState() != model.ScanStateIdle {
		t.Fatalf("scan did not finish in time")
	}

	// Stop when idle is safe
	resp, err = http.Post(ts.URL+"/api/scan/stop", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/scan/stop: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stop status=%d", resp.StatusCode)
	}

	// Rescan
	resp, err = http.Post(ts.URL+"/api/rescan", "application/json", strings.NewReader(`{"username":"freeone1","include_4char":false}`))
	if err != nil {
		t.Fatalf("POST /api/rescan: %v", err)
	}
	var rescanRes model.CheckResult
	_ = json.NewDecoder(resp.Body).Decode(&rescanRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rescanRes.Status != model.StatusAvailable {
		t.Fatalf("unexpected rescan response: status=%d body=%+v", resp.StatusCode, rescanRes)
	}

	// GET /api/results
	resp, err = http.Get(ts.URL + "/api/results?status=AVAILABLE")
	if err != nil {
		t.Fatalf("GET /api/results: %v", err)
	}
	var resultsResp struct {
		Items []model.CheckResult `json:"items"`
		Total int                 `json:"total"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&resultsResp)
	resp.Body.Close()
	if resultsResp.Total != 1 || len(resultsResp.Items) != 1 || resultsResp.Items[0].Username != "freeone1" {
		t.Fatalf("unexpected results: %+v", resultsResp)
	}

	// Exports
	for _, tc := range []struct {
		path    string
		contain string
		ctype   string
	}{
		{"/api/export/available.txt", "freeone1", "text/plain"},
		{"/api/export/results.csv", "freeone1,AVAILABLE", "text/csv"},
		{"/api/export/results.json", `"freeone1"`, "application/json"},
	} {
		resp, err = http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), tc.ctype) {
			t.Fatalf("%s bad status/ctype: %d %q", tc.path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(data), tc.contain) {
			t.Fatalf("%s missing %q: %s", tc.path, tc.contain, string(data))
		}
	}
}

func TestSSESnapshotAndNonBlockingHub(t *testing.T) {
	ts, srv, _, _ := setupTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	defer resp.Body.Close()

	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE content-type: %q", resp.Header.Get("Content-Type"))
	}

	reader := bufio.NewReader(resp.Body)
	eventLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read event line: %v", err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read data line: %v", err)
	}

	if strings.TrimSpace(eventLine) != "event: snapshot" {
		t.Fatalf("expected initial event: snapshot, got %q", eventLine)
	}
	if !strings.HasPrefix(dataLine, "data: ") {
		t.Fatalf("expected data line, got %q", dataLine)
	}
	var snap map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(dataLine, "data: ")), &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	for _, key := range []string{"state", "stats", "proxy_stats", "codespaces", "results"} {
		if _, ok := snap[key]; !ok {
			t.Fatalf("snapshot missing key %q: %+v", key, snap)
		}
	}

	// Non-blocking hub: slow subscriber must never block Broadcast.
	hub := srv.Hub()
	_, unsub := hub.Subscribe()
	defer unsub()
	done := make(chan struct{})
	go func() {
		for i := 0; i < sseSubscriberBuffer*3; i++ {
			hub.Broadcast("log", model.LogEntry{TS: "now", Level: "INFO", Msg: "burst"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Broadcast blocked on slow subscriber")
	}
}
