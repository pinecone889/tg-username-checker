package fragment

import (
	"context"
	"errors"
	"fmt"
	"html"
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
	reTmeTitle       = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_title\b[^"']*["'][^>]*>(.*?)</div>`)
	reTmeExtra       = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_extra\b[^"']*["'][^>]*>(.*?)</div>`)
	reTmeAdditional  = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_additional\b[^"']*["'][^>]*>(.*?)</div>`)
	reTmeContextLink = regexp.MustCompile(`(?is)<(?:a|div|span)\b[^>]*class\s*=\s*["'][^"']*\btgme_page_context_link\b[^"']*["'][^>]*>(.*?)</(?:a|div|span)>`)
	reTmeDesc        = regexp.MustCompile(`(?is)<div\b[^>]*class\s*=\s*["'][^"']*\btgme_page_description\b[^"']*["'][^>]*>(.*?)</div>`)
	reMetaTag        = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reAttrProp         = regexp.MustCompile(`(?is)\b(?:property|name)\s*=\s*["']([^"']+)["']`)
	reAttrContent          = regexp.MustCompile(`(?is)\bcontent\s*=\s*["']([^"']*)["']`)
	reGenericEmptyDesc     = regexp.MustCompile(`(?i)if\s+you\s+have\s+telegram\s*,\s*you\s+can\s+contact\s*@`)
	reGenericContactOgDesc = regexp.MustCompile(`(?i)\byou\s+can\s+contact\s*@`)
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

	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))

	title := extractFirstCleanMatch(reTmeTitle, body)
	extra := extractFirstCleanMatch(reTmeExtra, body)
	additional := extractFirstCleanMatch(reTmeAdditional, body)
	contextLink := extractFirstCleanMatch(reTmeContextLink, body)
	desc := extractFirstCleanMatch(reTmeDesc, body)
	hasPhoto := strings.Contains(lowerBody, "tgme_page_photo_image")
	hasVerified := strings.Contains(lowerBody, "tgme_page_verified")
	hasContextClass := strings.Contains(lowerBody, "tgme_page_context_link")

	ogTitle := extractMetaContent(body, "og:title")
	ogImage := extractMetaContent(body, "og:image")
	ogDesc := extractMetaContent(body, "og:description")
	lowerOgTitle := strings.ToLower(ogTitle)
	lowerOgImage := strings.ToLower(ogImage)
	lowerOgDesc := strings.ToLower(strings.TrimSpace(ogDesc))

	isHomepageTitle := strings.Contains(lowerOgTitle, "telegram") && strings.Contains(lowerOgTitle, "a new era of messaging")
	isGenericOgTitle := ogTitle == "" ||
		isHomepageTitle ||
		strings.EqualFold(ogTitle, "Telegram: Contact @"+normalizedUser) ||
		strings.EqualFold(ogTitle, "Telegram: Contact @")
	isCustomOgImage := ogImage != "" &&
		!strings.Contains(lowerOgImage, "telegram.org/img/t_logo")
	isGenericOgDesc := ogDesc == "" ||
		reGenericEmptyDesc.MatchString(ogDesc) ||
		reGenericContactOgDesc.MatchString(ogDesc) ||
		strings.Contains(lowerOgDesc, "fast. secure. powerful") ||
		strings.Contains(lowerOgDesc, "cloud-based mobile and desktop messaging") ||
		strings.Contains(lowerOgDesc, "a new era of messaging") ||
		strings.Contains(lowerOgDesc, "pure instant messaging")

	isGenericEmptyDesc := reGenericEmptyDesc.MatchString(desc)
	hasProfileDOM := title != "" || extra != "" || hasPhoto || hasVerified || additional != "" || hasContextClass
	hasTelegramMarkup := strings.Contains(lowerBody, "telegram") || strings.Contains(lowerBody, "tgme_")

	// Fail closed on generic Telegram homepage traps (e.g. t.me/ton).
	if isHomepageTitle && !hasProfileDOM {
		return "UNKNOWN", "общая страница Telegram (не профиль)"
	}

	// Any active profile signal proves the username is occupied on Telegram.
	// Meta-only signals (og:title/og:image/og:description) require Telegram markup so
	// captive portals and ISP block pages fail closed as UNKNOWN instead of TAKEN.
	if hasProfileDOM || (hasTelegramMarkup && (!isGenericOgTitle || isCustomOgImage || !isGenericOgDesc)) || (desc != "" && !isGenericEmptyDesc) {
		var parts []string
		if title != "" {
			parts = append(parts, title)
		} else if !isGenericOgTitle {
			parts = append(parts, ogTitle)
		}
		if extra != "" {
			parts = append(parts, extra)
		} else if additional != "" && len(parts) == 0 {
			parts = append(parts, additional)
		} else if contextLink != "" && len(parts) == 0 {
			parts = append(parts, contextLink)
		}
		if len(parts) == 0 && desc != "" && !isGenericEmptyDesc {
			parts = append(parts, desc)
		}
		if len(parts) == 0 && hasTelegramMarkup && !isGenericOgDesc {
			parts = append(parts, ogDesc)
		}
		if len(parts) == 0 && (hasPhoto || isCustomOgImage) {
			if normalizedUser != "" {
				parts = append(parts, "@"+normalizedUser)
			} else {
				parts = append(parts, "active profile")
			}
		}
		if len(parts) == 0 && hasVerified {
			if normalizedUser != "" {
				parts = append(parts, "@"+normalizedUser+" (verified)")
			} else {
				parts = append(parts, "verified profile")
			}
		}
		if len(parts) == 0 {
			if normalizedUser != "" {
				parts = append(parts, "@"+normalizedUser)
			} else {
				parts = append(parts, "active profile")
			}
		}
		return "TAKEN", truncateRunes(strings.Join(parts, " · "), 120)
	}

	// Strict empty-template confirmation: reject captive portals, junk 200 HTML,
	// or ambiguous pages as UNKNOWN (fail-closed).
	hasIconUser := strings.Contains(lowerBody, "tgme_icon_user")
	hasNoIndex := strings.Contains(lowerBody, "noindex, nofollow")
	if hasIconUser && (hasNoIndex || isGenericEmptyDesc) && hasTelegramMarkup {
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

// ParseTmeChannelResponse classifies a non-redirected HTTP response from
// https://t.me/s/{username} into "TAKEN", "EMPTY", "RATE_LIMITED", "BLOCKED",
// "ERROR", or "UNKNOWN".
func ParseTmeChannelResponse(httpStatus int, location string, body string, requestBaseURL string, username string) (stageStatus, summary string) {
	lowerBody := strings.ToLower(body)
	hasCF := containsCloudflareMarker(lowerBody)
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))

	switch httpStatus {
	case 429:
		return "RATE_LIMITED", "HTTP 429 Too Many Requests"
	case 403, 503:
		if hasCF {
			return "BLOCKED", fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus)
		}
		return "BLOCKED", fmt.Sprintf("HTTP %d", httpStatus)
	case 200:
		if hasCF {
			return "BLOCKED", "Cloudflare challenge"
		}
		if strings.Contains(lowerBody, "tgme_channel_info") ||
			strings.Contains(lowerBody, "tgme_widget_message") ||
			strings.Contains(lowerBody, "tgme_page_title") {
			return "TAKEN", "публичный канал t.me/s/"
		}
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized t.me/s/ response"
		}
		return "UNKNOWN", snippet
	case 301, 302, 303, 307, 308:
		if strings.TrimSpace(location) == "" || normalizedUser == "" {
			return "ERROR", "подозрительный редирект t.me/s/"
		}
		base := requestBaseURL
		if base == "" {
			base = DefaultTmeBaseURL
		}
		reqURL, err := url.Parse(strings.TrimRight(base, "/") + "/s/" + url.PathEscape(normalizedUser))
		if err != nil {
			return "ERROR", "подозрительный редирект t.me/s/"
		}
		locURL, err := reqURL.Parse(strings.TrimSpace(location))
		if err != nil {
			return "ERROR", "подозрительный редирект t.me/s/"
		}
		sameScheme := strings.EqualFold(locURL.Scheme, reqURL.Scheme)
		sameHost := strings.EqualFold(locURL.Host, reqURL.Host)
		locPath := strings.TrimRight(locURL.Path, "/")
		if sameScheme && sameHost && strings.EqualFold(locPath, "/"+normalizedUser) {
			return "EMPTY", "нет публичного канала"
		}
		return "ERROR", "подозрительный редирект t.me/s/"
	default:
		return "ERROR", fmt.Sprintf("HTTP %d", httpStatus)
	}
}

// CheckTmeChannelPreview fetches GET {tmeBaseURL}/s/{username} without
// following redirects, using a shallow copy of *client so it shares the exact
// Transport, proxy, and TCP kill-switch with zero extra sockets.
func CheckTmeChannelPreview(ctx context.Context, client *http.Client, tmeBaseURL, username string) (stageStatus, summary string, httpStatus int, err error) {
	if client == nil {
		return "", "", 0, errors.New("nil http client")
	}
	if tmeBaseURL == "" {
		tmeBaseURL = DefaultTmeBaseURL
	}
	tmeBaseURL = strings.TrimRight(tmeBaseURL, "/")

	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	targetURL := tmeBaseURL + "/s/" + url.PathEscape(normalizedUser)

	noRedir := *client
	noRedir.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	setBrowserHeaders(req)

	resp, err := noRedir.Do(req)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxTmeBodyBytes))
	if err != nil {
		return "", "", resp.StatusCode, fmt.Errorf("read body failed: %s", sanitizeError(err))
	}

	stageStatus, summary = ParseTmeChannelResponse(resp.StatusCode, resp.Header.Get("Location"), string(bodyBytes), tmeBaseURL, normalizedUser)
	return stageStatus, summary, resp.StatusCode, nil
}

func extractFirstCleanMatch(re *regexp.Regexp, body string) string {
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return cleanHTMLText(m[1])
}

func extractMetaContent(body, propertyName string) string {
	tags := reMetaTag.FindAllString(body, -1)
	for _, tag := range tags {
		pm := reAttrProp.FindStringSubmatch(tag)
		if len(pm) < 2 || !strings.EqualFold(strings.TrimSpace(pm[1]), propertyName) {
			continue
		}
		cm := reAttrContent.FindStringSubmatch(tag)
		if len(cm) < 2 {
			continue
		}
		return strings.TrimSpace(html.UnescapeString(cm[1]))
	}
	return ""
}

func truncateRunes(s string, maxChars int) string {
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return strings.TrimSpace(string(runes[:maxChars])) + "..."
}
