package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/fragment"
	"github.com/txsqlgit/tg-username-checker/internal/model"
	"github.com/txsqlgit/tg-username-checker/internal/proxies"
	"github.com/txsqlgit/tg-username-checker/internal/storage"
	"github.com/txsqlgit/tg-username-checker/internal/validator"
)

const (
	defaultConcurrency      = 3
	maxConcurrency          = 30
	defaultRequestTimeout   = 15 * time.Second
	defaultRetryBaseDelay   = 1 * time.Second
	defaultExportInterval   = 500 * time.Millisecond
	proxyStatsEmitInterval  = 250 * time.Millisecond
	maxBackoffShift         = 6
	killSwitchLogMsg        = "Kill Switch сработал: активных прокси не осталось — сканирование остановлено, основной IP не использовался"
)

var (
	// ErrScanInProgress is returned when Start is called while a scan is not idle.
	ErrScanInProgress = errors.New("scan already in progress")
	// ErrScanActive is returned when ClearHistory is called while a scan is active.
	ErrScanActive = errors.New("cannot clear history while scan is active")
)

// Callbacks receives live updates from the engine without holding engine mutexes.
type Callbacks struct {
	OnResult     func(model.CheckResult)
	OnStats      func(model.ScanStats)
	OnProxyStats func(model.ProxyStats)
	OnCleared    func(deleted int64, stats model.ScanStats)
	OnLog        func(model.LogEntry)
}

// Options configures a scanner Engine instance.
type Options struct {
	Store          *storage.Store
	Exporter       *storage.Exporter
	ProxyMgr       *proxies.Manager
	BaseURL        string
	TmeBaseURL     string
	NFTBaseURL     string
	PeerBaseURL    string
	ClientFactory  proxies.ClientFactory
	RequestTimeout time.Duration
	RetryBaseDelay time.Duration
	ExportInterval time.Duration
	Callbacks      Callbacks
}

type scanJob struct {
	username   string
	isFourChar bool
	attempt    int
	readyAt    time.Time
}

// jobQueue is an unbounded mutex-protected retry queue supporting delayed retries
// and immediate context cancellation without bounded-channel deadlocks.
type jobQueue struct {
	mu       sync.Mutex
	items    []scanJob
	inFlight int
	closed   bool
	notify   chan struct{}
}

func newJobQueue(initial []scanJob) *jobQueue {
	items := make([]scanJob, len(initial))
	copy(items, initial)
	return &jobQueue{
		items:  items,
		closed: len(items) == 0,
		notify: make(chan struct{}),
	}
}

func (q *jobQueue) broadcastLocked() {
	close(q.notify)
	q.notify = make(chan struct{})
}

func (q *jobQueue) pop(ctx context.Context) (scanJob, bool) {
	for {
		if ctx.Err() != nil {
			return scanJob{}, false
		}

		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return scanJob{}, false
		}
		if len(q.items) == 0 {
			ch := q.notify
			q.mu.Unlock()
			select {
			case <-ctx.Done():
				return scanJob{}, false
			case <-ch:
				continue
			}
		}

		now := time.Now()
		bestIdx := 0
		earliest := q.items[0].readyAt
		for i := 1; i < len(q.items); i++ {
			if q.items[i].readyAt.Before(earliest) {
				earliest = q.items[i].readyAt
				bestIdx = i
			}
		}

		if !earliest.After(now) {
			job := q.items[bestIdx]
			last := len(q.items) - 1
			q.items[bestIdx] = q.items[last]
			q.items = q.items[:last]
			q.inFlight++
			q.mu.Unlock()
			return job, true
		}

		wait := time.Until(earliest)
		ch := q.notify
		q.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return scanJob{}, false
		case <-ch:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (q *jobQueue) requeue(job scanJob) {
	q.mu.Lock()
	if q.inFlight > 0 {
		q.inFlight--
	}
	if !q.closed {
		q.items = append(q.items, job)
	}
	q.broadcastLocked()
	q.mu.Unlock()
}

func (q *jobQueue) finish() {
	q.mu.Lock()
	if q.inFlight > 0 {
		q.inFlight--
	}
	if len(q.items) == 0 && q.inFlight == 0 {
		q.closed = true
	}
	q.broadcastLocked()
	q.mu.Unlock()
}

func (q *jobQueue) shutdown() {
	q.mu.Lock()
	q.closed = true
	q.broadcastLocked()
	q.mu.Unlock()
}

// Engine coordinates concurrent Fragment.com username checks, retries, pause/resume,
// SQLite persistence, and atomic file exports.
type Engine struct {
	store          *storage.Store
	exporter       *storage.Exporter
	proxyMgr       *proxies.Manager
	baseURL        string
	tmeBaseURL     string
	nftBaseURL     string
	peerBaseURL    string
	clientFactory  proxies.ClientFactory
	requestTimeout time.Duration
	retryBaseDelay time.Duration
	exportInterval time.Duration
	callbacks      Callbacks

	opMu              sync.RWMutex
	mu                sync.Mutex
	clearing          bool
	state             model.ScanState
	sessionID         string
	startedAt         time.Time
	finishedAt        time.Time
	sessionStatuses   map[string]model.Status
	stats             model.ScanStats
	paused            bool
	pauseCh           chan struct{}
	cancel            context.CancelFunc
	queue             *jobQueue
	done              chan struct{}
	killSwitchTripped  bool
	lastExportAt       time.Time
	lastProxyEmitAt    time.Time
	lastProxyAlive     int
	lastProxyQuarantin int
}

// NewEngine constructs a scanner Engine with safe defaults.
func NewEngine(opts Options) *Engine {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = fragment.DefaultBaseURL
	}
	tmeBaseURL := strings.TrimRight(strings.TrimSpace(opts.TmeBaseURL), "/")
	if tmeBaseURL == "" {
		tmeBaseURL = fragment.DefaultTmeBaseURL
	}
	nftBaseURL := strings.TrimRight(strings.TrimSpace(opts.NFTBaseURL), "/")
	if nftBaseURL == "" {
		nftBaseURL = fragment.DefaultNFTBaseURL
	}
	peerBaseURL := strings.TrimRight(strings.TrimSpace(opts.PeerBaseURL), "/")
	if peerBaseURL == "" && baseURL == fragment.DefaultBaseURL {
		peerBaseURL = fragment.DefaultBaseURL
	}
	factory := opts.ClientFactory
	if factory == nil {
		factory = fragment.NewHTTPClient
	}
	reqTimeout := opts.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultRetryBaseDelay
	}
	exportInterval := opts.ExportInterval
	if exportInterval <= 0 {
		exportInterval = defaultExportInterval
	}

	return &Engine{
		store:           opts.Store,
		exporter:        opts.Exporter,
		proxyMgr:        opts.ProxyMgr,
		baseURL:         baseURL,
		tmeBaseURL:      tmeBaseURL,
		nftBaseURL:      nftBaseURL,
		peerBaseURL:     peerBaseURL,
		clientFactory:   factory,
		requestTimeout:  reqTimeout,
		retryBaseDelay:  retryBase,
		exportInterval:  exportInterval,
		callbacks:       opts.Callbacks,
		state:           model.ScanStateIdle,
		sessionStatuses: make(map[string]model.Status),
		stats: model.ScanStats{
			State: model.ScanStateIdle,
		},
	}
}

// SetTmeBaseURL overrides the t.me base URL used for Stages 2-3 cross-verification.
// Passing an empty string disables Stages 2-3 checks.
func (e *Engine) SetTmeBaseURL(raw string) {
	e.mu.Lock()
	e.tmeBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// SetNFTBaseURL overrides the nft.fragment.com base URL used for Stage 4 NFT checks.
// Passing an empty string disables Stage 4 checks.
func (e *Engine) SetNFTBaseURL(raw string) {
	e.mu.Lock()
	e.nftBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// SetPeerBaseURL overrides the Fragment base URL used for Stage 5 searchStarsRecipient checks.
// Passing an empty string disables Stage 5 checks.
func (e *Engine) SetPeerBaseURL(raw string) {
	e.mu.Lock()
	e.peerBaseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	e.mu.Unlock()
}

// State returns the current engine state.
func (e *Engine) State() model.ScanState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Stats returns a snapshot of the current scan statistics.
func (e *Engine) Stats() model.ScanStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshotStatsLocked()
}

// Start validates input, records INVALID usernames immediately, optionally skips
// already-checked usernames from SQLite, and launches the dynamic worker pool.
// ctx/cancel and done are initialized under the initial lock so Stop() during
// setup always cancels and waits cleanly.
func (e *Engine) Start(cfg model.ScanConfig) (queued, skippedChecked, invalidCount int, err error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	e.mu.Lock()
	if e.state != model.ScanStateIdle || e.clearing {
		e.mu.Unlock()
		cancel()
		return 0, 0, 0, ErrScanInProgress
	}
	e.state = model.ScanStateRunning
	e.paused = false
	e.pauseCh = nil
	e.cancel = cancel
	e.queue = nil
	e.done = done
	e.killSwitchTripped = false
	e.stats.State = model.ScanStateRunning
	e.mu.Unlock()

	finishRun := func(logMsg string) {
		cancel()
		e.mu.Lock()
		e.state = model.ScanStateIdle
		e.finishedAt = time.Now()
		e.paused = false
		if e.pauseCh != nil {
			close(e.pauseCh)
			e.pauseCh = nil
		}
		e.cancel = nil
		e.queue = nil
		e.done = nil
		e.stats.State = model.ScanStateIdle
		finalStats := e.snapshotStatsLocked()
		e.mu.Unlock()

		e.emitStats(finalStats)
		if logMsg != "" {
			e.emitLog("INFO", logMsg)
		}
		close(done)
	}

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	if concurrency > maxConcurrency {
		concurrency = maxConcurrency
	}
	jitterMin := cfg.JitterMinMS
	if jitterMin < 0 {
		jitterMin = 0
	}
	jitterMax := cfg.JitterMaxMS
	if jitterMax < jitterMin {
		jitterMax = jitterMin
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	if cfg.ProxyMode != "" && e.proxyMgr != nil {
		e.proxyMgr.SetMode(cfg.ProxyMode)
		e.emitProxyStats(e.proxyMgr.Stats())
	}

	rawParts := make([]string, 0, len(cfg.Usernames)+1)
	rawParts = append(rawParts, cfg.Usernames...)
	if strings.TrimSpace(cfg.UsernamesText) != "" {
		rawParts = append(rawParts, cfg.UsernamesText)
	}
	cleaned := validator.CleanInput(strings.Join(rawParts, "\n"))

	validJobs := make([]scanJob, 0, len(cleaned))
	invalidResults := make([]model.CheckResult, 0)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	for _, u := range cleaned {
		vr := validator.Validate(u, cfg.Include4Char)
		if !vr.Valid {
			invalidResults = append(invalidResults, model.CheckResult{
				Username:   vr.Username,
				Status:     model.StatusInvalid,
				Details:    vr.Reason,
				IsFourChar: vr.IsFourChar,
				CheckedAt:  nowStr,
			})
			continue
		}
		validJobs = append(validJobs, scanJob{
			username:   vr.Username,
			isFourChar: vr.IsFourChar,
		})
	}

	if cfg.SkipChecked && e.store != nil && len(validJobs) > 0 {
		names := make([]string, len(validJobs))
		byName := make(map[string]scanJob, len(validJobs))
		for i, j := range validJobs {
			names[i], byName[j.username] = j.username, j
		}
		unchecked, skipped, filterErr := e.store.FilterUnchecked(ctx, names)
		if filterErr != nil {
			if ctx.Err() != nil {
				finishRun("Scan stopped during setup")
				return 0, 0, 0, nil
			}
			e.emitLog("ERROR", fmt.Sprintf("Failed to filter checked usernames: %v", filterErr))
			finishRun("")
			return 0, 0, 0, filterErr
		}
		skippedChecked = skipped
		filtered := make([]scanJob, 0, len(unchecked))
		for _, u := range unchecked {
			if j, ok := byName[u]; ok {
				filtered = append(filtered, j)
			}
		}
		validJobs = filtered
	}

	if ctx.Err() != nil {
		finishRun("Scan stopped during setup")
		return 0, skippedChecked, 0, nil
	}

	queued = len(validJobs)
	invalidCount = len(invalidResults)
	sessionID := newSessionID()
	startedAt := time.Now()

	e.mu.Lock()
	e.sessionID = sessionID
	e.startedAt = startedAt
	e.finishedAt = time.Time{}
	e.sessionStatuses = make(map[string]model.Status, queued+invalidCount)
	e.stats = model.ScanStats{
		State: model.ScanStateRunning,
		Total: queued + invalidCount,
	}
	e.lastExportAt = time.Time{}
	initialStats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(initialStats)

	// Persist and emit INVALID usernames immediately without hitting Fragment.
	persistedInvalid := 0
	for _, res := range invalidResults {
		if ctx.Err() != nil {
			if persistedInvalid > 0 {
				e.flushExports(context.Background())
			}
			finishRun("Scan stopped during setup")
			return 0, skippedChecked, persistedInvalid, nil
		}
		e.finalizeResult(res, sessionID, false)
		persistedInvalid++
	}

	if queued == 0 || ctx.Err() != nil {
		if persistedInvalid > 0 {
			e.flushExports(context.Background())
		}
		msg := fmt.Sprintf("Scan finished immediately: queued=0, skipped=%d, invalid=%d", skippedChecked, invalidCount)
		if ctx.Err() != nil {
			msg = "Scan stopped during setup"
		}
		finishRun(msg)
		return 0, skippedChecked, persistedInvalid, nil
	}

	workers := concurrency
	if queued < workers {
		workers = queued
	}

	queue := newJobQueue(validJobs)

	e.mu.Lock()
	if ctx.Err() != nil || e.state == model.ScanStateStopping {
		e.mu.Unlock()
		queue.shutdown()
		if persistedInvalid > 0 {
			e.flushExports(context.Background())
		}
		finishRun("Scan stopped during setup")
		return 0, skippedChecked, persistedInvalid, nil
	}
	e.queue = queue
	e.mu.Unlock()

	e.emitLog("INFO", fmt.Sprintf("Scan started: session=%s, queued=%d, workers=%d, skipped=%d, invalid=%d, max_retries=%d",
		sessionID, queued, workers, skippedChecked, invalidCount, maxRetries))

	clientCache := newClientCache(e.clientFactory, e.requestTimeout)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.runWorker(ctx, cancel, sessionID, queue, clientCache, jitterMin, jitterMax, maxRetries)
		}()
	}

	go func() {
		wg.Wait()
		clientCache.closeIdle()
		e.flushExports(context.Background())

		st := e.Stats()
		finishRun(fmt.Sprintf("Scan completed: session=%s, processed=%d/%d, available=%d, auction=%d, taken=%d, sold=%d",
			sessionID, st.Processed, st.Total, st.Available, st.Auction, st.Taken, st.Sold))
	}()

	return queued, skippedChecked, invalidCount, nil
}

// Pause halts workers before new requests and flushes exports to disk.
func (e *Engine) Pause() model.ScanState {
	e.mu.Lock()
	if e.state != model.ScanStateRunning {
		state := e.state
		e.mu.Unlock()
		return state
	}
	e.state = model.ScanStatePaused
	e.paused = true
	e.pauseCh = make(chan struct{})
	e.stats.State = model.ScanStatePaused
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.flushExports(context.Background())
	e.emitStats(stats)
	e.emitLog("INFO", "Scan paused")
	return model.ScanStatePaused
}

// Resume wakes paused workers and continues scanning.
func (e *Engine) Resume() model.ScanState {
	e.mu.Lock()
	if e.state != model.ScanStatePaused {
		state := e.state
		e.mu.Unlock()
		return state
	}
	e.state = model.ScanStateRunning
	e.paused = false
	if e.pauseCh != nil {
		close(e.pauseCh)
		e.pauseCh = nil
	}
	e.stats.State = model.ScanStateRunning
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(stats)
	e.emitLog("INFO", "Scan resumed")
	return model.ScanStateRunning
}

// Stop cancels the active scan (even while paused or during Start setup), wakes
// all workers, waits for clean shutdown, flushes exports, and returns idle.
func (e *Engine) Stop() model.ScanState {
	e.mu.Lock()
	if e.state == model.ScanStateIdle {
		e.mu.Unlock()
		return model.ScanStateIdle
	}
	if e.state != model.ScanStateStopping {
		e.state = model.ScanStateStopping
		e.stats.State = model.ScanStateStopping
	}
	e.paused = false
	if e.pauseCh != nil {
		close(e.pauseCh)
		e.pauseCh = nil
	}
	cancel := e.cancel
	queue := e.queue
	done := e.done
	stoppingStats := e.snapshotStatsLocked()
	e.mu.Unlock()

	e.emitStats(stoppingStats)
	e.emitLog("INFO", "Stopping scan...")

	if cancel != nil {
		cancel()
	}
	if queue != nil {
		queue.shutdown()
	}
	if done != nil {
		<-done
	}
	return model.ScanStateIdle
}

// ClearHistory deletes all stored results, resets in-memory session state and stats,
// rewrites empty export files, and emits stats/cleared/log events.
// Serialized with Rescan and rejected with ErrScanActive while a scan is not idle.
func (e *Engine) ClearHistory(ctx context.Context) (int64, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.state != model.ScanStateIdle {
		e.mu.Unlock()
		return 0, ErrScanActive
	}
	e.clearing = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.clearing = false
		e.mu.Unlock()
	}()

	var deleted int64
	if e.store != nil {
		var err error
		deleted, err = e.store.ClearAll(ctx)
		if err != nil {
			e.emitLog("ERROR", fmt.Sprintf("Failed to clear SQLite history: %v", err))
			return 0, err
		}
	}

	e.mu.Lock()
	e.sessionID = ""
	e.startedAt = time.Time{}
	e.finishedAt = time.Time{}
	e.lastExportAt = time.Time{}
	e.killSwitchTripped = false
	e.sessionStatuses = make(map[string]model.Status)
	e.stats = model.ScanStats{State: model.ScanStateIdle}
	stats := e.snapshotStatsLocked()
	e.mu.Unlock()

	if e.exporter != nil {
		if err := e.exporter.WriteAll([]model.CheckResult{}); err != nil {
			e.emitLog("ERROR", fmt.Sprintf("Failed to clear export files: %v", err))
			return deleted, err
		}
	}

	e.emitStats(stats)
	if e.callbacks.OnCleared != nil {
		e.callbacks.OnCleared(deleted, stats)
	}
	e.emitLog("INFO", fmt.Sprintf("История очищена: удалено записей %d", deleted))
	return deleted, nil
}

// Rescan immediately re-checks a single username, updates SQLite and in-memory
// session stats, refreshes all export files, and emits live events.
func (e *Engine) Rescan(ctx context.Context, username string, include4Char bool) (model.CheckResult, error) {
	e.opMu.RLock()
	defer e.opMu.RUnlock()

	vr := validator.Validate(username, include4Char)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	e.mu.Lock()
	sessionID := e.sessionID
	if sessionID == "" {
		sessionID = "rescan"
	}
	e.mu.Unlock()

	var res model.CheckResult
	if !vr.Valid {
		res = model.CheckResult{
			Username:   vr.Username,
			Status:     model.StatusInvalid,
			Details:    vr.Reason,
			IsFourChar: vr.IsFourChar,
			CheckedAt:  nowStr,
		}
	} else {
		var killSwitch bool
		res, _, killSwitch = e.executeCheck(ctx, vr.Username, vr.IsFourChar, nil)
		if killSwitch {
			e.emitLog("ERROR", res.Details)
		}
	}

	e.finalizeResult(res, sessionID, true)
	e.emitLog("INFO", fmt.Sprintf("Rescan @%s -> %s (%dms)", res.Username, res.Status, res.LatencyMS))
	return res, nil
}

// executeCheck performs one username lookup enforcing the configured proxy mode.
// When proxy mode is not "direct" and no active proxy is available, it trips the
// Kill Switch and returns a non-retryable StatusError without ever dialing direct.
func (e *Engine) executeCheck(
	ctx context.Context,
	username string,
	isFourChar bool,
	cache *clientCache,
) (res model.CheckResult, retryable bool, killSwitch bool) {
	var (
		mode       = model.ProxyModeDirect
		proxyEntry *model.ProxyEntry
		proxyKey   string
		proxyDisp  string
	)
	if e.proxyMgr != nil {
		mode = e.proxyMgr.Mode()
		if mode != model.ProxyModeDirect {
			proxyEntry = e.proxyMgr.Next()
			if proxyEntry == nil {
				return model.CheckResult{
					Username:   username,
					Status:     model.StatusError,
					Details:    fmt.Sprintf("Kill Switch: нет живых прокси в режиме %s — прямой IP заблокирован", mode),
					IsFourChar: isFourChar,
					CheckedAt:  time.Now().UTC().Format(time.RFC3339),
				}, false, true
			}
			proxyKey = proxies.EntryKey(proxyEntry)
			proxyDisp = proxyEntry.Display
		}
	}

	var (
		client    *http.Client
		peerSess  *fragment.PeerSession
		clientErr error
	)
	if cache != nil {
		client, peerSess, clientErr = cache.get(proxyEntry)
	} else {
		client, clientErr = e.clientFactory(proxyEntry, e.requestTimeout)
		if clientErr == nil && client != nil {
			defer client.CloseIdleConnections()
		}
	}

	if clientErr != nil {
		res = model.CheckResult{
			Username:   username,
			Status:     model.StatusError,
			Details:    fmt.Sprintf("proxy client error: %v", clientErr),
			ProxyUsed:  proxyDisp,
			IsFourChar: isFourChar,
			CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		retryable = true
	} else {
		e.mu.Lock()
		tmeBase := e.tmeBaseURL
		nftBase := e.nftBaseURL
		peerBase := e.peerBaseURL
		e.mu.Unlock()
		res = fragment.CheckUsernameDeepWithPeer(ctx, client, peerSess, e.baseURL, tmeBase, nftBase, peerBase, username, isFourChar)
		res.ProxyUsed = proxyDisp
		retryable = isRetryableStatus(res)
	}

	// Skip proxy feedback if caller cancelled ctx mid-request.
	if ctx.Err() == nil && e.proxyMgr != nil && proxyKey != "" {
		if retryable {
			hardBan := res.Status == model.StatusRateLimited || res.Status == model.StatusBlocked
			e.proxyMgr.ReportFailure(proxyKey, hardBan)
		} else {
			e.proxyMgr.ReportSuccess(proxyKey, res.LatencyMS)
		}
		e.maybeEmitProxyStats(e.proxyMgr.Stats())
	}

	return res, retryable, false
}

func (e *Engine) markKillSwitch() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.killSwitchTripped {
		return false
	}
	e.killSwitchTripped = true
	return true
}

func (e *Engine) runWorker(
	ctx context.Context,
	cancel context.CancelFunc,
	sessionID string,
	queue *jobQueue,
	cache *clientCache,
	jitterMinMS int,
	jitterMaxMS int,
	maxRetries int,
) {
	first := true
	for {
		if !e.waitIfPaused(ctx) {
			return
		}

		job, ok := queue.pop(ctx)
		if !ok {
			return
		}

		if !e.waitIfPaused(ctx) {
			queue.finish()
			return
		}

		if !first && jitterMaxMS > 0 {
			delay := randomDurationMS(jitterMinMS, jitterMaxMS)
			if !sleepWithContext(ctx, delay) {
				queue.finish()
				return
			}
			if !e.waitIfPaused(ctx) {
				queue.finish()
				return
			}
		}
		first = false

		res, retryable, killSwitch := e.executeCheck(ctx, job.username, job.isFourChar, cache)
		if ctx.Err() != nil {
			queue.finish()
			return
		}
		if killSwitch {
			if e.markKillSwitch() {
				e.finalizeResult(res, sessionID, false)
				e.emitLog("ERROR", killSwitchLogMsg)
				queue.shutdown()
				cancel()
			}
			queue.finish()
			return
		}

		if retryable && job.attempt < maxRetries && ctx.Err() == nil {
			backoff := e.computeRetryDelay(job.attempt, jitterMinMS, jitterMaxMS)
			e.emitLog("WARN", fmt.Sprintf("Retry %d/%d for @%s after %s (wait %s)",
				job.attempt+1, maxRetries, job.username, res.Status, backoff.Round(time.Millisecond)))
			queue.requeue(scanJob{
				username:   job.username,
				isFourChar: job.isFourChar,
				attempt:    job.attempt + 1,
				readyAt:    time.Now().Add(backoff),
			})
			continue
		}

		e.finalizeResult(res, sessionID, false)
		queue.finish()
	}
}

func (e *Engine) finalizeResult(res model.CheckResult, sessionID string, forceExport bool) {
	if e.store != nil {
		if err := e.store.Upsert(context.Background(), res, sessionID); err != nil {
			e.emitLog("ERROR", fmt.Sprintf("SQLite upsert failed for @%s: %v", res.Username, err))
		}
	}

	e.mu.Lock()
	e.recordSessionStatusLocked(res.Username, res.Status)
	stats := e.snapshotStatsLocked()
	shouldExport := forceExport
	if !shouldExport && e.exporter != nil && time.Since(e.lastExportAt) >= e.exportInterval {
		e.lastExportAt = time.Now()
		shouldExport = true
	}
	e.mu.Unlock()

	if shouldExport {
		e.flushExports(context.Background())
	}

	e.emitResult(res)
	e.emitStats(stats)
}

func (e *Engine) flushExports(ctx context.Context) {
	if e.exporter == nil || e.store == nil {
		return
	}
	all, err := e.store.GetAll(ctx)
	if err != nil {
		e.emitLog("ERROR", fmt.Sprintf("Failed to load results for export: %v", err))
		return
	}
	if err := e.exporter.WriteAll(all); err != nil {
		e.emitLog("ERROR", fmt.Sprintf("Failed to write exports: %v", err))
		return
	}
	e.mu.Lock()
	e.lastExportAt = time.Now()
	e.mu.Unlock()
}

func (e *Engine) recordSessionStatusLocked(username string, newStatus model.Status) {
	key := strings.ToLower(strings.TrimSpace(username))
	if key == "" {
		return
	}
	if oldStatus, exists := e.sessionStatuses[key]; exists {
		if oldStatus == newStatus {
			return
		}
		e.adjustStatusCountLocked(oldStatus, -1)
		e.adjustStatusCountLocked(newStatus, 1)
		e.sessionStatuses[key] = newStatus
		return
	}

	e.sessionStatuses[key] = newStatus
	e.adjustStatusCountLocked(newStatus, 1)
	e.stats.Processed++
	if e.stats.Processed > e.stats.Total {
		e.stats.Total = e.stats.Processed
	}
}

func (e *Engine) adjustStatusCountLocked(status model.Status, delta int) {
	switch status {
	case model.StatusAvailable:
		e.stats.Available += delta
	case model.StatusAuction:
		e.stats.Auction += delta
	case model.StatusTaken:
		e.stats.Taken += delta
	case model.StatusSold:
		e.stats.Sold += delta
	case model.StatusRateLimited:
		e.stats.RateLimited += delta
	case model.StatusBlocked:
		e.stats.Blocked += delta
	case model.StatusInvalid:
		e.stats.Invalid += delta
	case model.StatusError:
		e.stats.Error += delta
	default:
		e.stats.Unknown += delta
	}
}

func (e *Engine) snapshotStatsLocked() model.ScanStats {
	s := e.stats
	s.State = e.state
	if !e.startedAt.IsZero() {
		end := time.Now()
		if !e.finishedAt.IsZero() {
			end = e.finishedAt
		}
		elapsed := end.Sub(e.startedAt)
		if elapsed < 0 {
			elapsed = 0
		}
		if s.Processed > 0 {
			s.ElapsedMS = elapsed.Milliseconds()
			if elapsed > 0 {
				s.RPS = float64(s.Processed) / elapsed.Seconds()
			}
		} else if e.state != model.ScanStateIdle {
			s.ElapsedMS = elapsed.Milliseconds()
		}
	}
	return s
}

func (e *Engine) waitIfPaused(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		e.mu.Lock()
		if !e.paused || e.pauseCh == nil {
			e.mu.Unlock()
			return true
		}
		ch := e.pauseCh
		e.mu.Unlock()

		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (e *Engine) computeRetryDelay(attempt, jitterMinMS, jitterMaxMS int) time.Duration {
	shift := attempt
	if shift > maxBackoffShift {
		shift = maxBackoffShift
	}
	base := e.retryBaseDelay * time.Duration(1<<shift)
	if jitterMaxMS > 0 {
		return base + randomDurationMS(jitterMinMS, jitterMaxMS)
	}
	maxExtra := base / 5
	if maxExtra <= 0 {
		return base
	}
	return base + randomDuration(0, maxExtra)
}

func isRetryableStatus(res model.CheckResult) bool {
	switch res.Status {
	case model.StatusRateLimited, model.StatusError:
		return true
	case model.StatusBlocked:
		return !fragment.IsNonRetryableBlockedDetails(res.Details)
	default:
		return false
	}
}

func (e *Engine) emitResult(res model.CheckResult) {
	if e.callbacks.OnResult != nil {
		e.callbacks.OnResult(res)
	}
}
func (e *Engine) emitStats(stats model.ScanStats) {
	if e.callbacks.OnStats != nil {
		e.callbacks.OnStats(stats)
	}
}
func (e *Engine) emitProxyStats(stats model.ProxyStats) {
	if e.callbacks.OnProxyStats != nil {
		e.callbacks.OnProxyStats(stats)
	}
}
func (e *Engine) maybeEmitProxyStats(stats model.ProxyStats) {
	if e.callbacks.OnProxyStats == nil {
		return
	}
	e.mu.Lock()
	changed := stats.Alive != e.lastProxyAlive || stats.Quarantined != e.lastProxyQuarantin
	due := e.lastProxyEmitAt.IsZero() || time.Since(e.lastProxyEmitAt) >= proxyStatsEmitInterval
	if changed || due {
		e.lastProxyAlive = stats.Alive
		e.lastProxyQuarantin = stats.Quarantined
		e.lastProxyEmitAt = time.Now()
		e.mu.Unlock()
		e.callbacks.OnProxyStats(stats)
		return
	}
	e.mu.Unlock()
}
func (e *Engine) emitLog(level, msg string) {
	if e.callbacks.OnLog != nil {
		e.callbacks.OnLog(model.LogEntry{TS: time.Now().UTC().Format(time.RFC3339), Level: level, Msg: msg})
	}
}

type cachedClient struct {
	client   *http.Client
	peerSess *fragment.PeerSession
}

type clientCache struct {
	mu      sync.Mutex
	factory proxies.ClientFactory
	timeout time.Duration
	direct  *cachedClient
	byProxy map[string]*cachedClient
}

func newClientCache(factory proxies.ClientFactory, timeout time.Duration) *clientCache {
	return &clientCache{
		factory: factory,
		timeout: timeout,
		byProxy: make(map[string]*cachedClient),
	}
}

func (c *clientCache) get(proxyEntry *model.ProxyEntry) (*http.Client, *fragment.PeerSession, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if proxyEntry == nil {
		if c.direct != nil {
			return c.direct.client, c.direct.peerSess, nil
		}
		client, err := c.factory(nil, c.timeout)
		if err != nil {
			return nil, nil, err
		}
		c.direct = &cachedClient{client: client, peerSess: &fragment.PeerSession{}}
		return c.direct.client, c.direct.peerSess, nil
	}

	key := proxies.EntryKey(proxyEntry)
	if existing, ok := c.byProxy[key]; ok {
		return existing.client, existing.peerSess, nil
	}
	client, err := c.factory(proxyEntry, c.timeout)
	if err != nil {
		return nil, nil, err
	}
	cc := &cachedClient{client: client, peerSess: &fragment.PeerSession{}}
	c.byProxy[key] = cc
	return cc.client, cc.peerSess, nil
}

func (c *clientCache) closeIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.direct != nil {
		c.direct.client.CloseIdleConnections()
	}
	for _, cc := range c.byProxy {
		cc.client.CloseIdleConnections()
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func randomDurationMS(minMS, maxMS int) time.Duration {
	if maxMS <= 0 {
		return 0
	}
	if minMS < 0 {
		minMS = 0
	}
	return randomDuration(time.Duration(minMS)*time.Millisecond, time.Duration(maxMS)*time.Millisecond)
}

func randomDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxD-minD)+1))
	if err != nil {
		return minD
	}
	return minD + time.Duration(n.Int64())
}

func newSessionID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(b[:]))
}
