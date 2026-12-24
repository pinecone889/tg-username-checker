package fragment

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// DefaultTmeBaseURL is the live Telegram web preview origin.
const DefaultTmeBaseURL = "https://t.me"

const maxTmeBodyBytes = 512 << 10 // 512 KiB

var (
	reTmeTitle = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_title\b[^"']*["'][^>]*>(.*?)</div>`)
	reTmeExtra = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_extra\b[^"']*["'][^>]*>(.*?)</div>`)
	reTmeDesc  = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_description\b[^"']*["'][^>]*>(.*?)</div>`)
)

// ParseTmeResponse classifies an HTTP response from https://t.me/{username}
// into "TAKEN", "EMPTY", "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN"
// alongside a compact summary string.
func ParseTmeResponse(httpStatus int, body string, username string) (tmeStatus string, summary string) {
	lowerBody := strings.ToLower(body)
	hasCF := containsCloudflareMarker(lowerBody)

	switch httpStatus {
	case 429:
		return "RATE_LIMITED", "HTTP 429 Too Many Requests"
	case 403, 503:
		if hasCF {
			return "BLOCKED", fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus)
		}
		return "BLOCKED", fmt.Sprintf("HTTP %d", httpStatus)
	case 200:
		// proceed below
	default:
		return "ERROR", fmt.Sprintf("HTTP %d", httpStatus)
	}

	if hasCF {
		return "BLOCKED", "Cloudflare challenge"
	}

	title := extractFirstCleanMatch(reTmeTitle, body)
	extra := extractFirstCleanMatch(reTmeExtra, body)
	desc := extractFirstCleanMatch(reTmeDesc, body)
	hasPhoto := strings.Contains(lowerBody, "tgme_page_photo_image")

	isGenericEmptyDesc := strings.Contains(strings.ToLower(desc), "if you have telegram, you can contact @")
	hasEmptyMarker := strings.Contains(lowerBody, "tgme_icon_user") ||
		strings.Contains(lowerBody, "noindex, nofollow") ||
		isGenericEmptyDesc

	// Active profile signals take precedence over empty-page markers.
	if title != "" || extra != "" || hasPhoto || (desc != "" && !hasEmptyMarker) {
		var parts []string
		if title != "" {
			parts = append(parts, title)
		}
		if extra != "" {
			parts = append(parts, extra)
		}
		if len(parts) == 0 && desc != "" && !isGenericEmptyDesc {
			parts = append(parts, desc)
		}
		if len(parts) == 0 && hasPhoto {
			u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
			if u != "" {
				parts = append(parts, "@"+u)
			} else {
				parts = append(parts, "active profile")
			}
		}
		return "TAKEN", truncateRunes(strings.Join(parts, " · "), 120)
	}

	if hasEmptyMarker {
		return "EMPTY", "профиль не найден"
	}

	snippet := compactSnippet(body, 120)
	if snippet == "" {
		return "UNKNOWN", "unrecognized t.me response"
	}
	return "UNKNOWN", snippet
}

// CheckTmeUsername fetches {tmeBaseURL}/{username} reusing the exact caller
// *http.Client (preserving its proxy, TCP kill-switch, remote DNS, and zero
// cookie jar).
func CheckTmeUsername(ctx context.Context, client *http.Client, tmeBaseURL, username string) (tmeStatus, summary string, httpStatus int, err error) {
	if client == nil {
		return "", "", 0, errors.New("nil http client")
	}
	if tmeBaseURL == "" {
		tmeBaseURL = DefaultTmeBaseURL
	}
	tmeBaseURL = strings.TrimRight(tmeBaseURL, "/")

	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	targetURL := tmeBaseURL + "/" + url.PathEscape(normalizedUser)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	setBrowserHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxTmeBodyBytes))
	if err != nil {
		return "", "", resp.StatusCode, fmt.Errorf("read body failed: %s", sanitizeError(err))
	}

	tmeStatus, summary = ParseTmeResponse(resp.StatusCode, string(bodyBytes), normalizedUser)
	return tmeStatus, summary, resp.StatusCode, nil
}

func extractFirstCleanMatch(re *regexp.Regexp, body string) string {
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return cleanHTMLText(m[1])
}

func truncateRunes(s string, maxChars int) string {
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return strings.TrimSpace(string(runes[:maxChars])) + "..."
}
