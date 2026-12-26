package fragment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxPeerBootstrapBytes = 512 << 10 // 512 KiB for /stars/buy bootstrap HTML
	maxPeerBodyBytes      = 64 << 10  // 64 KiB for /api?hash= JSON
	peerSessionTTL        = 15 * time.Minute
)

var (
	reFragmentAPIHash = regexp.MustCompile(`(?i)\\?/api\?hash=([a-f0-9]{8,64})`)
	reValidStelSSID   = regexp.MustCompile(`^[A-Za-z0-9._-]{4,128}$`)
)

// PeerSession caches an ephemeral anonymous Fragment CSRF session
// (api?hash + stel_ssid cookie) scoped to a single proxy/client without
// attaching any CookieJar or authentication tokens. Its mutex is never held
// across network I/O.
type PeerSession struct {
	mu        sync.Mutex
	hash      string
	stelSSID  string
	fetchedAt time.Time
}

func (s *PeerSession) get() (hash, ssid string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hash == "" || s.stelSSID == "" {
		return "", "", false
	}
	if !s.fetchedAt.IsZero() && time.Since(s.fetchedAt) >= peerSessionTTL {
		s.hash = ""
		s.stelSSID = ""
		s.fetchedAt = time.Time{}
		return "", "", false
	}
	return s.hash, s.stelSSID, true
}

func (s *PeerSession) set(hash, ssid string) {
	s.mu.Lock()
	s.hash = hash
	s.stelSSID = ssid
	s.fetchedAt = time.Now()
	s.mu.Unlock()
}

// invalidate clears the cached session only if it still matches (oldHash, oldSSID)
// so concurrent workers sharing one proxy never clobber a freshly refreshed session.
func (s *PeerSession) invalidate(oldHash, oldSSID string) {
	s.mu.Lock()
	if s.hash == oldHash && s.stelSSID == oldSSID {
		s.hash = ""
		s.stelSSID = ""
		s.fetchedAt = time.Time{}
	}
	s.mu.Unlock()
}

type fragmentPeerResponse struct {
	OK    bool               `json:"ok"`
	Error string             `json:"error"`
	Found *fragmentPeerFound `json:"found"`
}

type fragmentPeerFound struct {
	Name      string `json:"name"`
	Recipient string `json:"recipient"`
}

type fragmentAPIParser func(httpStatus int, body string, username string) (stageStatus, summary string)

// ParseFragmentPeerResponse classifies an HTTP response from Fragment's
// unauthenticated searchStarsRecipient JSON endpoint into "TAKEN", "EMPTY",
// "SESSION_EXPIRED", "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN".
func ParseFragmentPeerResponse(httpStatus int, body string, username string) (stageStatus, summary string) {
	if st, sum, done := classifyFragmentAPIHTTP(httpStatus, body); done {
		return st, sum
	}

	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))

	var parsed fragmentPeerResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized fragment peer response"
		}
		return "UNKNOWN", snippet
	}

	if parsed.OK && parsed.Found != nil {
		name := truncateRunes(cleanHTMLText(parsed.Found.Name), 80)
		if name == "" {
			if normalizedUser != "" {
				name = "@" + normalizedUser
			} else {
				name = "активный пользователь Telegram"
			}
		}
		return "TAKEN", name
	}

	unescapedErr := strings.TrimSpace(html.UnescapeString(parsed.Error))
	errLower := strings.ToLower(unescapedErr)
	switch {
	case strings.Contains(errLower, "assigned to a user"):
		return "TAKEN", "канал/бот/группа"
	case strings.Contains(errLower, "can't gift") || strings.Contains(errLower, "gift telegram stars"):
		return "TAKEN", "аккаунт с ограниченными подарками Telegram"
	case strings.Contains(errLower, "no telegram users found"):
		return "EMPTY", "активный профиль не найден"
	case strings.Contains(errLower, "bad request"):
		return "SESSION_EXPIRED", "сессия Fragment устарела"
	case errLower != "":
		return "UNKNOWN", truncateRunes(cleanHTMLText(unescapedErr), 120)
	default:
		return "UNKNOWN", "unrecognized fragment peer JSON payload"
	}
}

// CheckFragmentPeer queries Fragment's accountless searchStarsRecipient API
// reusing the exact caller *http.Client (proxy + TCP kill-switch + TLS 1.2+ +
// remote DNS + Jar: nil). Only an ephemeral anonymous stel_ssid CSRF cookie
// obtained from GET {peerBaseURL}/stars/buy is attached to the non-redirecting
// POST {peerBaseURL}/api?hash={hash}; no auth tokens are ever sent and no
// cookies can be replayed across redirects.
func CheckFragmentPeer(
	ctx context.Context,
	client *http.Client,
	sess *PeerSession,
	peerBaseURL string,
	username string,
) (stageStatus, summary string, httpStatus int, err error) {
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	form := url.Values{}
	form.Set("method", "searchStarsRecipient")
	form.Set("query", normalizedUser)
	form.Set("quantity", "50")
	return doFragmentAPI(ctx, client, sess, peerBaseURL, normalizedUser, form, ParseFragmentPeerResponse)
}

func classifyFragmentAPIHTTP(httpStatus int, body string) (stageStatus, summary string, done bool) {
	lowerBody := strings.ToLower(body)
	hasCF := containsCloudflareMarker(lowerBody)

	switch httpStatus {
	case 429:
		return "RATE_LIMITED", "HTTP 429 Too Many Requests", true
	case 403, 503:
		if hasCF {
			return "BLOCKED", fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus), true
		}
		return "BLOCKED", fmt.Sprintf("HTTP %d", httpStatus), true
	case 200:
		if hasCF {
			return "BLOCKED", "Cloudflare challenge", true
		}
		return "", "", false
	default:
		return "ERROR", fmt.Sprintf("HTTP %d", httpStatus), true
	}
}

// doFragmentAPI executes an unauthenticated Fragment JSON RPC (Stages 5, 6, 7)
// sharing the per-proxy PeerSession, lock-free bootstrap, CAS invalidation with
// refresh-once on "Bad request", shallow no-redirect client copy, and 64 KiB cap.
func doFragmentAPI(
	ctx context.Context,
	client *http.Client,
	sess *PeerSession,
	peerBaseURL string,
	normalizedUser string,
	form url.Values,
	parseFn fragmentAPIParser,
) (stageStatus, summary string, httpStatus int, err error) {
	if client == nil {
		return "", "", 0, errors.New("nil http client")
	}
	if sess == nil {
		sess = &PeerSession{}
	}
	if peerBaseURL == "" {
		peerBaseURL = DefaultBaseURL
	}
	peerBaseURL = strings.TrimRight(peerBaseURL, "/")

	for attempt := 0; attempt < 2; attempt++ {
		hash, ssid, ok := sess.get()
		if !ok {
			var bootCode int
			var bootStage, bootSummary string
			hash, ssid, bootStage, bootSummary, bootCode, err = bootstrapPeerSession(ctx, client, peerBaseURL)
			if err != nil {
				return "", "", bootCode, err
			}
			if bootStage != "" {
				return bootStage, bootSummary, bootCode, nil
			}
			sess.set(hash, ssid)
		}

		stageStatus, summary, httpStatus, err = postFragmentAPIForm(ctx, client, peerBaseURL, hash, ssid, normalizedUser, form, parseFn)
		if err != nil {
			return "", "", httpStatus, err
		}
		if stageStatus == "SESSION_EXPIRED" {
			sess.invalidate(hash, ssid)
			if attempt == 0 {
				continue
			}
			return "ERROR", "Fragment CSRF session rejected after refresh", httpStatus, nil
		}
		return stageStatus, summary, httpStatus, nil
	}

	return "ERROR", "Fragment CSRF session refresh exhausted", httpStatus, nil
}

func bootstrapPeerSession(
	ctx context.Context,
	client *http.Client,
	peerBaseURL string,
) (hash, ssid, failStage, failSummary string, httpStatus int, err error) {
	targetURL := peerBaseURL + "/stars/buy"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", "", "", 0, errors.New(sanitizeError(err))
	}
	setBrowserHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", "", 0, errors.New(sanitizeError(err))
	}
	defer resp.Body.Close()

	httpStatus = resp.StatusCode
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerBootstrapBytes))
	if err != nil {
		return "", "", "", "", httpStatus, fmt.Errorf("read bootstrap body failed: %s", sanitizeError(err))
	}

	body := string(bodyBytes)
	if st, sum, done := classifyFragmentAPIHTTP(httpStatus, body); done {
		return "", "", st, sum, httpStatus, nil
	}

	for _, c := range resp.Cookies() {
		if strings.EqualFold(c.Name, "stel_ssid") && reValidStelSSID.MatchString(c.Value) {
			ssid = c.Value
			break
		}
	}
	if m := reFragmentAPIHash.FindStringSubmatch(body); len(m) >= 2 {
		hash = m[1]
	}

	if hash == "" || ssid == "" {
		return "", "", "UNKNOWN", "не удалось получить CSRF-сессию Fragment (/stars/buy)", httpStatus, nil
	}
	return hash, ssid, "", "", httpStatus, nil
}

func postFragmentAPIForm(
	ctx context.Context,
	client *http.Client,
	peerBaseURL string,
	hash string,
	ssid string,
	username string,
	form url.Values,
	parseFn fragmentAPIParser,
) (stageStatus, summary string, httpStatus int, err error) {
	// Shallow copy with ErrUseLastResponse guarantees Cookie: stel_ssid is
	// never replayed across any HTTP redirect while sharing the exact Transport
	// and killSwitchDialer.
	noRedir := *client
	noRedir.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	targetURL := peerBaseURL + "/api?hash=" + url.QueryEscape(hash)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	setBrowserHeaders(req)
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", peerBaseURL+"/stars/buy")
	req.Header.Set("Cookie", "stel_ssid="+ssid)

	resp, err := noRedir.Do(req)
	if err != nil {
		return "", "", 0, errors.New(sanitizePeerError(err, ssid))
	}
	defer resp.Body.Close()

	httpStatus = resp.StatusCode
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerBodyBytes))
	if err != nil {
		return "", "", httpStatus, fmt.Errorf("read peer body failed: %s", sanitizePeerError(err, ssid))
	}

	stageStatus, summary = parseFn(httpStatus, string(bodyBytes), username)
	return stageStatus, summary, httpStatus, nil
}

func sanitizePeerError(err error, ssid string) string {
	msg := sanitizeError(err)
	if ssid != "" {
		msg = strings.ReplaceAll(msg, ssid, "***")
	}
	return msg
}
