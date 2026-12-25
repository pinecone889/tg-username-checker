package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/generator"
	"github.com/txsqlgit/tg-username-checker/internal/model"
	"github.com/txsqlgit/tg-username-checker/internal/proxies"
	"github.com/txsqlgit/tg-username-checker/internal/scanner"
	"github.com/txsqlgit/tg-username-checker/internal/storage"
)

//go:embed static/index.html
var embeddedIndexHTML []byte

const (
	appVersion          = "1.3.0"
	maxRequestBodyBytes = 10 << 20 // 10 MiB
	maxMultipartMemory  = 4 << 20  // 4 MiB
	defaultResultsLimit = 500
	maxResultsLimit     = 2000
	sseKeepAliveEvery   = 25 * time.Second
)

// Options configures the HTTP server.
type Options struct {
	Store          *storage.Store
	Exporter       *storage.Exporter
	ProxyMgr       *proxies.Manager
	Engine         *scanner.Engine
	Hub            *SSEHub
	ProxyCheckURL  string
	ProxyCheckURLs []string
	GitHubURLs     []string
	Codespaces     *bool
}

// Server exposes the embedded SPA, REST API, and SSE event stream.
type Server struct {
	store          *storage.Store
	exporter       *storage.Exporter
	proxyMgr       *proxies.Manager
	engine         *scanner.Engine
	hub            *SSEHub
	proxyCheckURLs []string
	githubURLs     []string
	codespaces     bool
	mux            *http.ServeMux
}

// New constructs a Server with all routes registered.
func New(opts Options) *Server {
	hub := opts.Hub
	if hub == nil {
		hub = NewSSEHub()
	}
	var checkURLs []string
	for _, raw := range opts.ProxyCheckURLs {
		if u := strings.TrimSpace(raw); u != "" {
			checkURLs = append(checkURLs, u)
		}
	}
	if len(checkURLs) == 0 {
		if u := strings.TrimSpace(opts.ProxyCheckURL); u != "" {
			checkURLs = []string{u}
		} else {
			checkURLs = append([]string(nil), proxies.DefaultHealthCheckURLs...)
		}
	}
	cs := detectCodespaces()
	if opts.Codespaces != nil {
		cs = *opts.Codespaces
	}

	s := &Server{
		store:          opts.Store,
		exporter:       opts.Exporter,
		proxyMgr:       opts.ProxyMgr,
		engine:         opts.Engine,
		hub:            hub,
		proxyCheckURLs: checkURLs,
		githubURLs:     opts.GitHubURLs,
		codespaces:     cs,
		mux:            http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Hub returns the server's SSE broadcast hub.
func (s *Server) Hub() *SSEHub {
	return s.hub
}

// Handler returns the root HTTP handler with baseline security headers applied.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/events", s.handleEvents)
	s.mux.HandleFunc("/api/generate", s.handleGenerate)
	s.mux.HandleFunc("/api/scan/start", s.handleScanStart)
	s.mux.HandleFunc("/api/scan/pause", s.handleScanPause)
	s.mux.HandleFunc("/api/scan/resume", s.handleScanResume)
	s.mux.HandleFunc("/api/scan/stop", s.handleScanStop)
	s.mux.HandleFunc("/api/scan/status", s.handleScanStatus)
	s.mux.HandleFunc("/api/rescan", s.handleRescan)
	s.mux.HandleFunc("/api/results", s.handleResults)
	s.mux.HandleFunc("/api/results/clear", s.handleResultsClear)
	s.mux.HandleFunc("/api/proxies/load", s.handleProxiesLoad)
	s.mux.HandleFunc("/api/proxies/fetch", s.handleProxiesFetch)
	s.mux.HandleFunc("/api/proxies/check", s.handleProxiesCheck)
	s.mux.HandleFunc("/api/proxies/mode", s.handleProxiesMode)
	s.mux.HandleFunc("/api/proxies/status", s.handleProxiesStatus)
	s.mux.HandleFunc("/api/export/available.txt", s.handleExportTXT)
	s.mux.HandleFunc("/api/export/results.csv", s.handleExportCSV)
	s.mux.HandleFunc("/api/export/results.json", s.handleExportJSON)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(embeddedIndexHTML)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	state := s.engineState()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"version":    appVersion,
		"codespaces": s.codespaces,
		"scanning":   state == model.ScanStateRunning || state == model.ScanStatePaused || state == model.ScanStateStopping,
		"state":      state,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Subscribe before taking the snapshot so no events between snapshot and subscribe are lost.
	ch, unsubscribe := s.hub.Subscribe()
	defer unsubscribe()

	recent := make([]model.CheckResult, 0)
	if s.store != nil {
		if items, _, err := s.store.Query(r.Context(), "", "", defaultResultsLimit, 0); err == nil {
			recent = items
		}
	}

	snapshot := map[string]any{
		"state":       s.engineState(),
		"stats":       s.engineStats(),
		"proxy_stats": s.proxyStats(),
		"codespaces":  s.codespaces,
		"results":     recent,
	}
	if err := WriteSSE(w, flusher, "snapshot", snapshot); err != nil {
		return
	}

	ticker := time.NewTicker(sseKeepAliveEvery)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	var cfg model.GeneratorConfig
	if err := decodeJSON(w, r, &cfg, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var skipFn func(string) bool
	if cfg.SkipChecked && s.store != nil {
		ctx := r.Context()
		skipFn = func(u string) bool {
			checked, err := s.store.IsChecked(ctx, u)
			return err == nil && checked
		}
	}

	usernames, skipped := generator.Generate(cfg, skipFn)
	if usernames == nil {
		usernames = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"usernames":       usernames,
		"generated":       len(usernames),
		"skipped_checked": skipped,
	})
}

type scanStartRequest struct {
	UsernamesText string          `json:"usernames_text"`
	Usernames     []string        `json:"usernames"`
	Concurrency   *int            `json:"concurrency"`
	JitterMinMS   *int            `json:"jitter_min_ms"`
	JitterMaxMS   *int            `json:"jitter_max_ms"`
	Include4Char  bool            `json:"include_4char"`
	SkipChecked   bool            `json:"skip_checked"`
	MaxRetries    *int            `json:"max_retries"`
	ProxyMode     model.ProxyMode `json:"proxy_mode"`
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}

	var req scanStartRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	concurrency := 3
	if req.Concurrency != nil {
		concurrency = *req.Concurrency
	}
	jitterMin := 300
	if req.JitterMinMS != nil {
		jitterMin = *req.JitterMinMS
	}
	jitterMax := 800
	if req.JitterMaxMS != nil {
		jitterMax = *req.JitterMaxMS
	}
	maxRetries := 3
	if req.MaxRetries != nil {
		maxRetries = *req.MaxRetries
	}

	cfg := model.ScanConfig{
		UsernamesText: req.UsernamesText,
		Usernames:     req.Usernames,
		Concurrency:   concurrency,
		JitterMinMS:   jitterMin,
		JitterMaxMS:   jitterMax,
		Include4Char:  req.Include4Char,
		SkipChecked:   req.SkipChecked,
		MaxRetries:    maxRetries,
		ProxyMode:     req.ProxyMode,
	}

	queued, skipped, invalidCount, err := s.engine.Start(cfg)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, scanner.ErrScanInProgress) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"started":         queued > 0,
		"queued":          queued,
		"skipped_checked": skipped,
		"invalid_count":   invalidCount,
	})
}

func (s *Server) handleScanPause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}
	state := s.engine.Pause()
	writeJSON(w, http.StatusOK, map[string]any{"state": state})
}

func (s *Server) handleScanResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}
	state := s.engine.Resume()
	writeJSON(w, http.StatusOK, map[string]any{"state": state})
}

func (s *Server) handleScanStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}
	state := s.engine.Stop()
	writeJSON(w, http.StatusOK, map[string]any{
		"state":     state,
		"cancelled": true,
	})
}

func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":       s.engineState(),
		"stats":       s.engineStats(),
		"proxy_stats": s.proxyStats(),
		"codespaces":  s.codespaces,
	})
}

func (s *Server) handleRescan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}
	var req struct {
		Username     string `json:"username"`
		Include4Char bool   `json:"include_4char"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
		return
	}
	res, err := s.engine.Rescan(r.Context(), req.Username, req.Include4Char)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	q := r.URL.Query()
	statusFilter := q.Get("status")
	searchQuery := q.Get("q")

	limit := defaultResultsLimit
	if rawLimit := q.Get("limit"); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxResultsLimit {
		limit = maxResultsLimit
	}

	offset := 0
	if rawOffset := q.Get("offset"); rawOffset != "" {
		if n, err := strconv.Atoi(rawOffset); err == nil && n >= 0 {
			offset = n
		}
	}

	items := make([]model.CheckResult, 0)
	total := 0
	if s.store != nil {
		var err error
		items, total, err = s.store.Query(r.Context(), statusFilter, searchQuery, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
		"stats": s.engineStats(),
	})
}

func (s *Server) handleResultsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner unavailable"})
		return
	}

	deleted, err := s.engine.ClearHistory(r.Context())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, scanner.ErrScanActive) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cleared": true,
		"deleted": deleted,
		"stats":   s.engineStats(),
	})
}

func (s *Server) handleProxiesLoad(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.proxyMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "proxy manager unavailable"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	ct := strings.ToLower(r.Header.Get("Content-Type"))

	var (
		text          string
		defaultScheme string
	)

	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxMultipartMemory); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid multipart upload: %v", err)})
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()

		defaultScheme = r.FormValue("default_scheme")
		file, _, err := r.FormFile("file")
		if err != nil {
			text = r.FormValue("text")
			if strings.TrimSpace(text) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing proxy file or text"})
				return
			}
		} else {
			defer file.Close()
			data, readErr := io.ReadAll(io.LimitReader(file, maxRequestBodyBytes))
			if readErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("read upload failed: %v", readErr)})
				return
			}
			text = string(data)
		}
	} else {
		var req struct {
			Text          string `json:"text"`
			DefaultScheme string `json:"default_scheme"`
		}
		if err := decodeJSON(w, r, &req, false); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		text = req.Text
		defaultScheme = req.DefaultScheme
	}

	parsed, rejected, duplicates := s.proxyMgr.LoadCustom(text, defaultScheme)
	if parsed > 0 {
		s.proxyMgr.SetMode(model.ProxyModeCustom)
	}
	stats := s.proxyMgr.Stats()
	s.hub.Broadcast("proxy_stats", stats)
	s.hub.Broadcast("log", model.LogEntry{
		TS:    time.Now().UTC().Format(time.RFC3339),
		Level: "INFO",
		Msg:   fmt.Sprintf("Loaded custom proxies: parsed=%d, rejected=%d, duplicates=%d", parsed, rejected, duplicates),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"parsed":      parsed,
		"rejected":    rejected,
		"duplicates":  duplicates,
		"proxy_stats": stats,
	})
}

func (s *Server) handleProxiesFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.proxyMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "proxy manager unavailable"})
		return
	}

	var req struct {
		HealthCheck *bool `json:"health_check"`
		Limit       int   `json:"limit"`
		TargetAlive int   `json:"target_alive"`
		TimeoutMS   int   `json:"timeout_ms"`
	}
	if err := decodeJSON(w, r, &req, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	healthCheck := true
	if req.HealthCheck != nil {
		healthCheck = *req.HealthCheck
	}
	timeout := clampHealthCheckTimeout(req.TimeoutMS)

	fetched, rejected, duplicates, err := s.proxyMgr.FetchGitHub(r.Context(), s.githubURLs)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("proxy fetch failed: %v", err)})
		return
	}

	// Switch to github mode so subsequent health check and rotation use the fetched pool.
	s.proxyMgr.SetMode(model.ProxyModeGitHub)
	s.hub.Broadcast("log", model.LogEntry{
		TS:    time.Now().UTC().Format(time.RFC3339),
		Level: "INFO",
		Msg:   fmt.Sprintf("Fetched GitHub proxies: fetched=%d, rejected=%d, duplicates=%d", fetched, rejected, duplicates),
	})

	var stats model.ProxyStats
	if healthCheck {
		targetAlive := req.TargetAlive
		if targetAlive <= 0 {
			targetAlive = proxies.DefaultTargetAlive
		}
		stats = s.proxyMgr.HealthCheckWithTarget(r.Context(), s.proxyCheckURLs, req.Limit, targetAlive, timeout, func(ps model.ProxyStats) {
			s.hub.Broadcast("proxy_stats", ps)
		})
	} else {
		stats = s.proxyMgr.Stats()
		s.hub.Broadcast("proxy_stats", stats)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"fetched":     fetched,
		"proxy_stats": stats,
	})
}

func (s *Server) handleProxiesCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.proxyMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "proxy manager unavailable"})
		return
	}

	var req struct {
		Limit       int `json:"limit"`
		TargetAlive int `json:"target_alive"`
		TimeoutMS   int `json:"timeout_ms"`
	}
	if err := decodeJSON(w, r, &req, true); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	timeout := clampHealthCheckTimeout(req.TimeoutMS)

	stats := s.proxyMgr.HealthCheckWithTarget(r.Context(), s.proxyCheckURLs, req.Limit, req.TargetAlive, timeout, func(ps model.ProxyStats) {
		s.hub.Broadcast("proxy_stats", ps)
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"proxy_stats": stats,
	})
}

func (s *Server) handleProxiesMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.proxyMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "proxy manager unavailable"})
		return
	}

	var req struct {
		Mode model.ProxyMode `json:"mode"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proxyMgr.SetMode(req.Mode)
	stats := s.proxyMgr.Stats()
	s.hub.Broadcast("proxy_stats", stats)
	writeJSON(w, http.StatusOK, map[string]any{
		"proxy_stats": stats,
	})
}

func (s *Server) handleProxiesStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	writeJSON(w, http.StatusOK, s.proxyStats())
}

func (s *Server) handleExportTXT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	results, err := s.allResults(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	data := storage.FormatAvailableTXT(results)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="available.txt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	results, err := s.allResults(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	data, err := storage.FormatCSV(results)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="results.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleExportJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	results, err := s.allResults(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	data, err := storage.FormatJSON(results)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="results.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) allResults(ctx context.Context) ([]model.CheckResult, error) {
	if s.store == nil {
		return []model.CheckResult{}, nil
	}
	return s.store.GetAll(ctx)
}

func (s *Server) engineState() model.ScanState {
	if s.engine == nil {
		return model.ScanStateIdle
	}
	return s.engine.State()
}

func (s *Server) engineStats() model.ScanStats {
	if s.engine == nil {
		return model.ScanStats{State: model.ScanStateIdle}
	}
	return s.engine.Stats()
}

func (s *Server) proxyStats() model.ProxyStats {
	if s.proxyMgr == nil {
		return model.ProxyStats{Mode: model.ProxyModeDirect, Sample: []model.ProxyPublic{}}
	}
	return s.proxyMgr.Stats()
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func clampHealthCheckTimeout(timeoutMS int) time.Duration {
	if timeoutMS <= 0 {
		return 0 // defer to proxies package default
	}
	d := time.Duration(timeoutMS) * time.Millisecond
	if d < time.Second {
		return time.Second
	}
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func detectCodespaces() bool {
	return strings.EqualFold(os.Getenv("CODESPACES"), "true") ||
		strings.TrimSpace(os.Getenv("CODESPACE_NAME")) != ""
}
