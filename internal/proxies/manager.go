package proxies

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

const (
	// DefaultTargetAlive is the adaptive target of live dual-target proxies
	// sought on refresh (provides a comfortable buffer above 50).
	DefaultTargetAlive = 60

	defaultHealthCheckLimit      = 12000
	maxHealthCheckLimit          = 20000
	maxTargetAlive               = 300
	defaultHealthCheckTime       = 5 * time.Second
	healthCheckWorkers           = 280
	defaultFetchTimeout          = 15 * time.Second
	maxFetchBodyBytes            = 5 << 20 // 5 MB per list
	maxHealthCheckBodyBytes      = 512 << 10
	quarantineHardBanThreshold   = 2
	quarantineTransientThreshold = 3
	maxSampleSize                = 60
	progressEmitInterval         = 150 * time.Millisecond
	defaultBrowserUserAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// DefaultHealthCheckURLs lists the default dual-target health check URLs.
var DefaultHealthCheckURLs = []string{
	"https://fragment.com",
	"https://t.me",
}

var cloudflareMarkers = []string{
	"cf-browser-verification",
	"challenge-platform",
	"just a moment...",
	"attention required! | cloudflare",
	"cf-turnstile",
}

// ClientFactory builds an HTTP client configured to route through the provided proxy.
// Decoupling via this function avoids an import cycle with internal/fragment.
type ClientFactory func(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error)

type proxyPool struct {
	entries        []model.ProxyEntry
	index          map[string]int
	cursor         int
	hasHealthCheck bool
	targetAlive    int
}

func newProxyPool(entries []model.ProxyEntry) *proxyPool {
	p := &proxyPool{
		entries: make([]model.ProxyEntry, len(entries)),
		index:   make(map[string]int, len(entries)),
	}
	copy(p.entries, entries)
	p.rebuildIndex()
	return p
}

func (p *proxyPool) rebuildIndex() {
	p.index = make(map[string]int, len(p.entries))
	for i := range p.entries {
		p.index[EntryKey(&p.entries[i])] = i
	}
}

func (p *proxyPool) find(displayOrKey string) (int, bool) {
	if idx, ok := p.index[displayOrKey]; ok {
		return idx, true
	}
	for i := range p.entries {
		if p.entries[i].Display == displayOrKey {
			return i, true
		}
	}
	return -1, false
}

// Manager manages separate custom and GitHub proxy pools, mode switching,
// pre-flight health checks, smart rotation, and automatic quarantine.
type Manager struct {
	mu      sync.RWMutex
	mode    model.ProxyMode
	custom  *proxyPool
	github  *proxyPool
	factory ClientFactory

	checking   bool
	checked    int
	checkTotal int
}

// NewManager creates a proxy manager in direct mode.
func NewManager(factory ClientFactory) *Manager {
	if factory == nil {
		factory = defaultHTTPClientFactory
	}
	return &Manager{
		mode:    model.ProxyModeDirect,
		custom:  newProxyPool(nil),
		github:  newProxyPool(nil),
		factory: factory,
	}
}

// SetMode switches the active proxy mode while preserving loaded pools.
func (m *Manager) SetMode(mode model.ProxyMode) {
	m.mu.Lock()
	m.mode = mode.Normalize()
	m.mu.Unlock()
}

// Mode returns the current proxy mode.
func (m *Manager) Mode() model.ProxyMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// LoadCustom parses and replaces the custom proxy pool without affecting the GitHub pool.
func (m *Manager) LoadCustom(raw, defaultScheme string) (parsed, rejected, duplicates int) {
	entries, rejected, duplicates := ParseList(raw, defaultScheme)

	m.mu.Lock()
	m.custom = newProxyPool(entries)
	m.mu.Unlock()

	return len(entries), rejected, duplicates
}

// HealthCheck probes up to limit proxies from the active pool against targetURL
// (or DefaultHealthCheckURLs when targetURL is empty).
func (m *Manager) HealthCheck(
	ctx context.Context,
	targetURL string,
	limit int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return m.HealthCheckTargets(ctx, DefaultHealthCheckURLs, limit, timeout, onProgress)
	}
	return m.HealthCheckTargets(ctx, []string{targetURL}, limit, timeout, onProgress)
}

// HealthCheckTargets probes up to limit proxies from the active pool sequentially
// across all targetURLs using a single proxied HTTP client per proxy, updates
// liveness and summed latency, sorts alive proxies fastest-first, and emits
// onProgress callbacks without holding the manager mutex.
func (m *Manager) HealthCheckTargets(
	ctx context.Context,
	targetURLs []string,
	limit int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	return m.HealthCheckWithTarget(ctx, targetURLs, limit, 0, timeout, onProgress)
}

// HealthCheckWithTarget probes up to limit proxies sequentially across all
// targetURLs. When targetAlive > 0, probing stops early via context cancellation
// as soon as targetAlive proxies pass all targets, so dead tail sockets abort
// promptly without overwriting unchecked entries.
func (m *Manager) HealthCheckWithTarget(
	ctx context.Context,
	targetURLs []string,
	limit int,
	targetAlive int,
	timeout time.Duration,
	onProgress func(model.ProxyStats),
) model.ProxyStats {
	targetsList := normalizeTargetURLs(targetURLs)
	if limit <= 0 {
		limit = defaultHealthCheckLimit
	}
	if limit > maxHealthCheckLimit {
		limit = maxHealthCheckLimit
	}
	if targetAlive < 0 {
		targetAlive = 0
	}
	if targetAlive > maxTargetAlive {
		targetAlive = maxTargetAlive
	}
	if timeout <= 0 {
		timeout = defaultHealthCheckTime
	}

	m.mu.Lock()
	if m.checking {
		stats := m.statsLocked()
		m.mu.Unlock()
		return stats
	}
	pool := m.activePoolLocked()
	if pool == nil || len(pool.entries) == 0 {
		stats := m.statsLocked()
		m.mu.Unlock()
		return stats
	}

	checkCount := len(pool.entries)
	if checkCount > limit {
		checkCount = limit
	}
	targets := make([]model.ProxyEntry, checkCount)
	copy(targets, pool.entries[:checkCount])

	m.checking = true
	m.checked = 0
	m.checkTotal = checkCount
	pool.targetAlive = targetAlive
	initialStats := m.statsLocked()
	factory := m.factory
	m.mu.Unlock()

	var (
		completed  int
		aliveFound int
		finalStats model.ProxyStats
		finalized  bool
	)
	defer func() {
		if finalized {
			return
		}
		m.mu.Lock()
		if completed > 0 {
			sortPoolEntries(pool)
			pool.hasHealthCheck = true
			pool.cursor = 0
		}
		m.checking = false
		m.mu.Unlock()
	}()

	if onProgress != nil {
		onProgress(initialStats)
	}

	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()

	workers := healthCheckWorkers
	if len(targets) < workers {
		workers = len(targets)
	}

	jobs := make(chan model.ProxyEntry, len(targets))
	for _, entry := range targets {
		jobs <- entry
	}
	close(jobs)

	var (
		lastEmitAt time.Time
		wg         sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range jobs {
				if probeCtx.Err() != nil {
					return
				}

				alive, latencyMS := probeProxyTargets(probeCtx, factory, &entry, targetsList, timeout)
				// Never record aborted in-flight probes as dead or checked when
				// canceled due to parent cancellation or reaching targetAlive.
				if !alive && probeCtx.Err() != nil {
					return
				}

				key := EntryKey(&entry)
				var (
					shouldEmit    bool
					progressStats model.ProxyStats
					reachedTarget bool
				)

				m.mu.Lock()
				if idx, ok := pool.find(key); ok {
					e := &pool.entries[idx]
					if alive {
						e.Alive = true
						e.Quarantined = false
						e.FailStreak = 0
						e.LatencyMS = latencyMS
						aliveFound++
						if targetAlive > 0 && aliveFound >= targetAlive {
							reachedTarget = true
						}
					} else {
						e.Alive = false
						e.LatencyMS = latencyMS
					}
				}
				m.checked++
				completed++
				if onProgress != nil && (reachedTarget || lastEmitAt.IsZero() || time.Since(lastEmitAt) >= progressEmitInterval) {
					lastEmitAt = time.Now()
					progressStats = m.statsLocked()
					shouldEmit = true
				}
				m.mu.Unlock()

				if reachedTarget {
					probeCancel()
				}
				if shouldEmit {
					onProgress(progressStats)
				}
			}
		}()
	}

	wg.Wait()

	m.mu.Lock()
	if completed > 0 {
		sortPoolEntries(pool)
		pool.hasHealthCheck = true
		pool.cursor = 0
	}
	m.checking = false
	finalStats = m.statsLocked()
	finalized = true
	m.mu.Unlock()

	if onProgress != nil {
		onProgress(finalStats)
	}

	return finalStats
}

func normalizeTargetURLs(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return DefaultHealthCheckURLs
	}
	return out
}

// Next selects the next eligible proxy from the active pool using round-robin
// rotation. In direct mode it returns nil. Returned entries are copies.
func (m *Manager) Next() *model.ProxyEntry {
	m.mu.Lock()
	defer m.mu.Unlock()

	pool := m.activePoolLocked()
	if pool == nil || len(pool.entries) == 0 {
		return nil
	}

	// Prefer alive non-quarantined entries when available.
	if cp, ok := pickNext(pool, true); ok {
		return cp
	}

	// Before a health check runs, allow rotating unchecked non-quarantined entries.
	if !pool.hasHealthCheck {
		if cp, ok := pickNext(pool, false); ok {
			return cp
		}
	}

	return nil
}

func pickNext(pool *proxyPool, requireAlive bool) (*model.ProxyEntry, bool) {
	n := len(pool.entries)
	start := pool.cursor % n
	for i := 0; i < n; i++ {
		idx := (start + i) % n
		e := pool.entries[idx]
		if e.Quarantined {
			continue
		}
		if requireAlive && !e.Alive {
			continue
		}
		pool.cursor = (idx + 1) % n
		cp := e
		return &cp, true
	}
	return nil, false
}

// ReportSuccess resets the failure streak and updates latency for the matching proxy.
func (m *Manager) ReportSuccess(displayOrKey string, latencyMS int64) {
	if displayOrKey == "" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	pool, idx, ok := m.findEntryLocked(displayOrKey)
	if !ok {
		return
	}
	e := &pool.entries[idx]
	e.FailStreak = 0
	if latencyMS >= 0 {
		e.LatencyMS = latencyMS
	}
}

// ReportFailure increments the consecutive failure streak for the matching proxy.
// Hard bans (403/429/Cloudflare/soft-block) quarantine after 2 consecutive hits;
// transient network errors quarantine after 3 consecutive hits.
func (m *Manager) ReportFailure(displayOrKey string, hardBan bool) {
	if displayOrKey == "" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	pool, idx, ok := m.findEntryLocked(displayOrKey)
	if !ok {
		return
	}
	e := &pool.entries[idx]
	e.FailStreak++
	threshold := quarantineTransientThreshold
	if hardBan {
		threshold = quarantineHardBanThreshold
	}
	if e.FailStreak >= threshold {
		e.Quarantined = true
		e.Alive = false
	}
}

// Stats returns a sanitized snapshot of the active proxy pool (no passwords or raw URLs).
func (m *Manager) Stats() model.ProxyStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statsLocked()
}

func (m *Manager) statsLocked() model.ProxyStats {
	stats := model.ProxyStats{
		Mode:       m.mode,
		Checking:   m.checking,
		Checked:    m.checked,
		CheckTotal: m.checkTotal,
		Sample:     []model.ProxyPublic{},
	}

	pool := m.activePoolLocked()
	if pool == nil {
		return stats
	}

	stats.TargetAlive = pool.targetAlive
	stats.Total = len(pool.entries)
	sampleLen := len(pool.entries)
	if sampleLen > maxSampleSize {
		sampleLen = maxSampleSize
	}
	stats.Sample = make([]model.ProxyPublic, 0, sampleLen)

	var (
		protocols    map[string]int
		latencySum   int64
		latencyCount int64
		bestLatency  int64
	)

	for i := range pool.entries {
		e := pool.entries[i]
		if e.Alive && !e.Quarantined {
			stats.Alive++
			if protocols == nil {
				protocols = make(map[string]int, 4)
			}
			protocols[e.Scheme]++
			if e.LatencyMS > 0 {
				latencySum += e.LatencyMS
				latencyCount++
				if bestLatency == 0 || e.LatencyMS < bestLatency {
					bestLatency = e.LatencyMS
				}
			}
		}
		if e.Quarantined {
			stats.Quarantined++
		}
		if len(stats.Sample) < maxSampleSize {
			stats.Sample = append(stats.Sample, e.Public())
		}
	}

	if len(protocols) > 0 {
		stats.Protocols = protocols
	}
	if latencyCount > 0 {
		stats.AvgLatencyMS = latencySum / latencyCount
		stats.BestLatencyMS = bestLatency
	}

	return stats
}

func (m *Manager) activePoolLocked() *proxyPool {
	switch m.mode {
	case model.ProxyModeCustom:
		return m.custom
	case model.ProxyModeGitHub:
		return m.github
	default:
		return nil
	}
}

func (m *Manager) findEntryLocked(displayOrKey string) (*proxyPool, int, bool) {
	if active := m.activePoolLocked(); active != nil {
		if idx, ok := active.find(displayOrKey); ok {
			return active, idx, true
		}
	}
	for _, pool := range []*proxyPool{m.custom, m.github} {
		if idx, ok := pool.find(displayOrKey); ok {
			return pool, idx, true
		}
	}
	return nil, -1, false
}

func sortPoolEntries(pool *proxyPool) {
	sort.SliceStable(pool.entries, func(i, j int) bool {
		a, b := pool.entries[i], pool.entries[j]
		ra, rb := entrySortRank(a), entrySortRank(b)
		if ra != rb {
			return ra < rb
		}
		if ra == 0 && a.LatencyMS != b.LatencyMS {
			return a.LatencyMS < b.LatencyMS
		}
		return false
	})
	pool.rebuildIndex()
}

func entrySortRank(e model.ProxyEntry) int {
	if e.Alive && !e.Quarantined {
		return 0
	}
	if !e.Quarantined {
		return 1
	}
	return 2
}

func probeProxyTargets(
	ctx context.Context,
	factory ClientFactory,
	entry *model.ProxyEntry,
	targetURLs []string,
	timeout time.Duration,
) (alive bool, totalLatencyMS int64) {
	client, err := factory(entry, timeout)
	if err != nil || client == nil {
		return false, 0
	}
	defer client.CloseIdleConnections()

	var totalLatency int64
	for _, targetURL := range targetURLs {
		if ctx.Err() != nil {
			return false, totalLatency
		}
		ok, latency := probeSingleTarget(ctx, client, targetURL, timeout)
		totalLatency += latency
		if !ok {
			return false, totalLatency
		}
	}

	return true, totalLatency
}

func probeSingleTarget(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	timeout time.Duration,
) (ok bool, latencyMS int64) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, 0
	}
	req.Header.Set("User-Agent", defaultBrowserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return false, latency
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthCheckBodyBytes))
	if err != nil {
		return false, latency
	}
	if resp.StatusCode != http.StatusOK {
		return false, latency
	}
	body := string(bodyBytes)
	if hasCloudflareMarker(body) {
		return false, latency
	}
	if !isExpectedTargetBody(targetURL, body) {
		return false, latency
	}

	return true, latency
}

func isExpectedTargetBody(targetURL, body string) bool {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	lower := strings.ToLower(body)
	switch {
	case host == "fragment.com" || strings.HasSuffix(host, ".fragment.com"):
		return strings.Contains(lower, "fragment")
	case host == "t.me" || strings.HasSuffix(host, ".t.me"):
		return strings.Contains(lower, "telegram")
	default:
		return true
	}
}

func hasCloudflareMarker(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range cloudflareMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func newStrictDirectClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		},
		ForceAttemptHTTP2: true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
	}
}

func defaultHTTPClientFactory(proxy *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
	if proxy == nil {
		return newStrictDirectClient(timeout), nil
	}
	if proxy.Scheme != "http" && proxy.Scheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q for default factory", proxy.Scheme)
	}
	proxyURL, err := url.Parse(EntryKey(proxy))
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
	}, nil
}
