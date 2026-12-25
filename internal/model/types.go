package model

import "strings"

// Status represents the availability or error state of a Telegram username.
type Status string

const (
	StatusAvailable   Status = "AVAILABLE"
	StatusAuction     Status = "AUCTION"
	StatusTaken       Status = "TAKEN"
	StatusSold        Status = "SOLD"
	StatusRateLimited Status = "RATE_LIMITED"
	StatusBlocked     Status = "BLOCKED"
	StatusInvalid     Status = "INVALID"
	StatusError       Status = "ERROR"
	StatusUnknown     Status = "UNKNOWN"
)

// ProxyMode controls how outbound HTTP requests are routed.
type ProxyMode string

const (
	ProxyModeDirect ProxyMode = "direct"
	ProxyModeCustom ProxyMode = "custom"
	ProxyModeGitHub ProxyMode = "github"
)

// Normalize converts empty or unrecognized proxy modes to ProxyModeDirect.
func (m ProxyMode) Normalize() ProxyMode {
	switch ProxyMode(strings.ToLower(strings.TrimSpace(string(m)))) {
	case ProxyModeCustom:
		return ProxyModeCustom
	case ProxyModeGitHub:
		return ProxyModeGitHub
	default:
		return ProxyModeDirect
	}
}

// ScanState describes the lifecycle state of the scanning engine.
type ScanState string

const (
	ScanStateIdle     ScanState = "idle"
	ScanStateRunning  ScanState = "running"
	ScanStatePaused   ScanState = "paused"
	ScanStateStopping ScanState = "stopping"
)

// CheckResult is the canonical result of checking a single username.
type CheckResult struct {
	Username   string `json:"username"`
	Status     Status `json:"status"`
	Details    string `json:"details"`
	HTTPStatus int    `json:"http_status"`
	ProxyUsed  string `json:"proxy_used"`
	LatencyMS  int64  `json:"latency_ms"`
	IsFourChar bool   `json:"is_four_char"`
	CheckedAt  string `json:"checked_at"`
}

// ScanStats summarizes engine progress and outcome counters.
type ScanStats struct {
	State       ScanState `json:"state"`
	Total       int       `json:"total"`
	Processed   int       `json:"processed"`
	Available   int       `json:"available"`
	Auction     int       `json:"auction"`
	Taken       int       `json:"taken"`
	Sold        int       `json:"sold"`
	RateLimited int       `json:"rate_limited"`
	Blocked     int       `json:"blocked"`
	Invalid     int       `json:"invalid"`
	Error       int       `json:"error"`
	Unknown     int       `json:"unknown"`
	RPS         float64   `json:"rps"`
	ElapsedMS   int64     `json:"elapsed_ms"`
}

// ProxyEntry holds full proxy metadata including credentials omitted from JSON.
type ProxyEntry struct {
	Raw         string `json:"-"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"-"`
	Password    string `json:"-"`
	Display     string `json:"display"`
	Alive       bool   `json:"alive"`
	Quarantined bool   `json:"quarantined"`
	FailStreak  int    `json:"fail_streak"`
	LatencyMS   int64  `json:"latency_ms"`
}

// Public returns a credential-free projection safe for API responses and logs.
func (p ProxyEntry) Public() ProxyPublic {
	return ProxyPublic{
		Display:     p.Display,
		Scheme:      p.Scheme,
		LatencyMS:   p.LatencyMS,
		Alive:       p.Alive,
		Quarantined: p.Quarantined,
	}
}

// ProxyPublic is the sanitized view of a proxy exposed over HTTP/SSE.
type ProxyPublic struct {
	Display     string `json:"display"`
	Scheme      string `json:"scheme"`
	LatencyMS   int64  `json:"latency_ms"`
	Alive       bool   `json:"alive"`
	Quarantined bool   `json:"quarantined"`
}

// ProxyStats summarizes the proxy pool state and a sanitized sample.
type ProxyStats struct {
	Mode          ProxyMode      `json:"mode"`
	Total         int            `json:"total"`
	Alive         int            `json:"alive"`
	Quarantined   int            `json:"quarantined"`
	Checking      bool           `json:"checking"`
	Checked       int            `json:"checked"`
	CheckTotal    int            `json:"check_total"`
	TargetAlive   int            `json:"target_alive,omitempty"`
	AvgLatencyMS  int64          `json:"avg_latency_ms"`
	BestLatencyMS int64          `json:"best_latency_ms"`
	Protocols     map[string]int `json:"protocols,omitempty"`
	Sample        []ProxyPublic  `json:"sample"`
}

// ScanConfig specifies parameters for starting a scan job.
type ScanConfig struct {
	UsernamesText string    `json:"usernames_text"`
	Usernames     []string  `json:"usernames"`
	Concurrency   int       `json:"concurrency"`
	JitterMinMS   int       `json:"jitter_min_ms"`
	JitterMaxMS   int       `json:"jitter_max_ms"`
	Include4Char  bool      `json:"include_4char"`
	SkipChecked   bool      `json:"skip_checked"`
	MaxRetries    int       `json:"max_retries"`
	ProxyMode     ProxyMode `json:"proxy_mode"`
}

// Normalize clamps scan configuration values to safe defaults.
func (c *ScanConfig) Normalize() {
	c.ProxyMode = c.ProxyMode.Normalize()
	if c.Concurrency <= 0 {
		c.Concurrency = 3
	}
	if c.JitterMinMS < 0 {
		c.JitterMinMS = 0
	}
	if c.JitterMaxMS < c.JitterMinMS {
		c.JitterMaxMS = c.JitterMinMS
	}
	if c.MaxRetries < 0 {
		c.MaxRetries = 0
	}
}

// GeneratorConfig specifies parameters for procedural username generation.
type GeneratorConfig struct {
	MinLen            int    `json:"min_len"`
	MaxLen            int    `json:"max_len"`
	Count             int    `json:"count"`
	Style             string `json:"style"`
	Prefix            string `json:"prefix"`
	Suffix            string `json:"suffix"`
	Alphabet          string `json:"alphabet"`
	IncludeDigits     bool   `json:"include_digits"`
	IncludeUnderscore bool   `json:"include_underscore"`
	Include4Char      bool   `json:"include_4char"`
	SkipChecked       bool   `json:"skip_checked"`
}

// Normalize trims fields and applies safe defaults for generation bounds.
func (c *GeneratorConfig) Normalize() {
	c.Style = strings.ToLower(strings.TrimSpace(c.Style))
	c.Prefix = strings.ToLower(strings.TrimSpace(c.Prefix))
	c.Suffix = strings.ToLower(strings.TrimSpace(c.Suffix))
	c.Alphabet = strings.TrimSpace(c.Alphabet)
	if c.MinLen <= 0 {
		if c.Include4Char {
			c.MinLen = 4
		} else {
			c.MinLen = 5
		}
	}
	if !c.Include4Char && c.MinLen < 5 {
		c.MinLen = 5
	}
	if c.MaxLen < c.MinLen {
		c.MaxLen = c.MinLen
	}
	if c.Count <= 0 {
		c.Count = 200
	}
}

// LogEntry represents a structured log line streamed to clients.
type LogEntry struct {
	TS    string `json:"ts"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}
