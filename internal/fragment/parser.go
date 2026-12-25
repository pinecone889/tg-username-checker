package fragment

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

const (
	fourCharAuctionSuffix = " | Только аукцион/покупка на Fragment (бесплатной регистрации 4-символьных нет)"
	botOnlySuffix         = " | Имена на «bot» регистрируются только для ботов через @BotFather (не для личных аккаунтов и каналов)"
	comingSoonSuffix      = " | Fragment: запланирован аукцион (Coming soon)"
	softBlockDetails      = "Fragment вернул пустую страницу / редирект на главную (soft rate-limit прокси)"
)

var cloudflareMarkers = []string{
	"cf-browser-verification",
	"challenge-platform",
	"just a moment...",
	"attention required! | cloudflare",
	"cf-turnstile",
}

var (
	reHeaderStatus = regexp.MustCompile(`(?is)<[a-z0-9]+\b[^>]*class\s*=\s*["'][^"']*\btm-section-header-status\b[^"']*\b(tm-status-(?:avail|taken|unavail|banned))\b[^"']*["'][^>]*>(.*?)</[a-z0-9]+>`)
	reHeaderStatusRev = regexp.MustCompile(`(?is)<[a-z0-9]+\b[^>]*class\s*=\s*["'][^"']*\b(tm-status-(?:avail|taken|unavail|banned))\b[^"']*\btm-section-header-status\b[^"']*["'][^>]*>(.*?)</[a-z0-9]+>`)
	reAnyStatus    = regexp.MustCompile(`(?is)<[a-z0-9]+\b[^>]*class\s*=\s*["'][^"']*\b(tm-status-(?:avail|taken|unavail|banned))\b[^"']*["'][^>]*>(.*?)</[a-z0-9]+>`)
	reTags         = regexp.MustCompile(`(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>|<[^>]+>`)
	reTableStart   = regexp.MustCompile(`(?is)<table\b`)
	reTableRow     = regexp.MustCompile(`(?is)<tr\b[^>]*>.*?</tr>`)
	reDataLater    = regexp.MustCompile(`(?is)\bdata-later\s*=\s*(?:["']\s*1\s*["']|1(?:\s|>|/))`)
	reWhitespace   = regexp.MustCompile(`\s+`)
)

type statusMatch struct {
	class string
	text  string
}

// ParseResponse converts an HTTP response from fragment.com into a canonical
// Status and detail string.
func ParseResponse(httpStatus int, finalURL string, body string, username string, isFourChar bool) (model.Status, string) {
	lowerBody := strings.ToLower(body)
	hasCF := containsCloudflareMarker(lowerBody)

	// 1. Evaluate HTTP status before HTML parsing.
	switch httpStatus {
	case 429:
		return model.StatusRateLimited, "HTTP 429 Too Many Requests"
	case 403, 503:
		if hasCF {
			return model.StatusBlocked, fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus)
		}
		return model.StatusBlocked, fmt.Sprintf("HTTP %d", httpStatus)
	case 200:
		// proceed below
	default:
		return model.StatusError, fmt.Sprintf("HTTP %d", httpStatus)
	}

	// 2. Evaluate Cloudflare challenge markers before Fragment HTML parsing.
	if hasCF {
		return model.StatusBlocked, "Cloudflare challenge"
	}

	target := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	isQueryRedirect := isQueryURL(finalURL)

	// 3. Isolate the exact data-username="@{username}" row when present.
	row, foundRow := extractExactUserRow(body, target)

	var status model.Status
	var details string

	if foundRow {
		matches := findStatusMatches(row, false)
		hasBanned := strings.Contains(strings.ToLower(row), "tm-status-banned")
		status, details = mapStatusMatches(matches, hasBanned, row)
		if status == model.StatusAvailable && hasDataLater(row) {
			details += comingSoonSuffix
		}
	} else if isQueryRedirect {
		if !hasAnyStatusOrRow(body, lowerBody) && isFragmentEmptyShell(lowerBody) {
			return model.StatusRateLimited, softBlockDetails
		}
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return model.StatusUnknown, fmt.Sprintf("no exact row for @%s on query page", target)
		}
		return model.StatusUnknown, fmt.Sprintf("no exact row for @%s on query page: %s", target, snippet)
	} else {
		if !hasAnyStatusOrRow(body, lowerBody) && (isRootPath(finalURL) || isFragmentEmptyShell(lowerBody)) {
			return model.StatusRateLimited, softBlockDetails
		}
		// On direct /username/{u} pages, inspect the header section before any
		// similar-usernames table so neighboring rows never pollute the result.
		headerScope := body
		if loc := reTableStart.FindStringIndex(body); loc != nil {
			headerScope = body[:loc[0]]
		}
		hasBanned := strings.Contains(strings.ToLower(headerScope), "tm-status-banned")
		matches := findStatusMatches(headerScope, true)
		if len(matches) == 0 {
			matches = findStatusMatches(headerScope, false)
		}
		status, details = mapStatusMatches(matches, hasBanned, headerScope)
	}

	if isFourChar && (status == model.StatusAvailable || status == model.StatusAuction) {
		details += fourCharAuctionSuffix
	}
	return status, details
}

func hasAnyStatusOrRow(body, lowerBody string) bool {
	return reAnyStatus.MatchString(body) || strings.Contains(lowerBody, "data-username=")
}

func isRootPath(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Query().Has("query") {
		return false
	}
	return u.Path == "" || u.Path == "/"
}

func isFragmentEmptyShell(lowerBody string) bool {
	if strings.Contains(lowerBody, "connect ton") {
		return true
	}
	return strings.Contains(lowerBody, "fragment") &&
		strings.Contains(lowerBody, "usernames") &&
		strings.Contains(lowerBody, "numbers")
}

func containsCloudflareMarker(lowerBody string) bool {
	for _, marker := range cloudflareMarkers {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func isQueryURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	if u, err := url.Parse(rawURL); err == nil {
		if u.Query().Has("query") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(rawURL), "?query=")
}

func extractExactUserRow(body, username string) (string, bool) {
	if username == "" {
		return "", false
	}
	quoted := regexp.QuoteMeta(username)
	dataAttrRe, err := regexp.Compile(`(?is)<tr\b[^>]*\bdata-username\s*=\s*["']@` + quoted + `["'][^>]*>.*?</tr>`)
	if err == nil {
		if row := dataAttrRe.FindString(body); row != "" {
			return row, true
		}
	}
	// Fallback for /?query= redirects where non-Unavailable rows (Taken/Sold/Auction)
	// omit data-username="@{u}" and link via href="/username/{u}".
	hrefRe, err := regexp.Compile(`(?i)\bhref\s*=\s*["']/username/` + quoted + `["'?#]`)
	if err != nil {
		return "", false
	}
	for _, row := range reTableRow.FindAllString(body, -1) {
		if hrefRe.MatchString(row) {
			return row, true
		}
	}
	return "", false
}

func hasDataLater(row string) bool {
	return reDataLater.MatchString(row)
}

func findStatusMatches(scope string, headerOnly bool) []statusMatch {
	var raw [][]string
	if headerOnly {
		raw = append(raw, reHeaderStatus.FindAllStringSubmatch(scope, -1)...)
		raw = append(raw, reHeaderStatusRev.FindAllStringSubmatch(scope, -1)...)
	} else {
		raw = reAnyStatus.FindAllStringSubmatch(scope, -1)
	}
	if len(raw) == 0 {
		return nil
	}
	out := make([]statusMatch, 0, len(raw))
	for _, m := range raw {
		out = append(out, statusMatch{
			class: strings.ToLower(strings.TrimSpace(m[1])),
			text:  cleanHTMLText(m[2]),
		})
	}
	return out
}

func mapStatusMatches(matches []statusMatch, hasBanned bool, fallbackScope string) (model.Status, string) {
	// Prefer explicit non-banned status tokens first so Sold + BANNED maps to
	// SOLD ("Продан и заблокирован на Fragment (Sold / BANNED)") instead of standalone BLOCKED.
	for _, m := range matches {
		lowerText := strings.ToLower(m.text)
		switch m.class {
		case "tm-status-avail":
			switch lowerText {
			case "", "available":
				return model.StatusAuction, "Аукцион Fragment (Available)"
			case "on auction":
				return model.StatusAuction, "Идёт аукцион Fragment (On auction)"
			case "for sale":
				return model.StatusAuction, "Продаётся на Fragment (For sale)"
			default:
				return model.StatusAuction, fmt.Sprintf("Аукцион Fragment (%s)", m.text)
			}
		case "tm-status-taken":
			if lowerText == "" || lowerText == "taken" {
				return model.StatusTaken, "Занят в Telegram (Fragment: Taken)"
			}
			return model.StatusTaken, fmt.Sprintf("Занят в Telegram (Fragment: %s)", m.text)
		case "tm-status-unavail":
			if strings.Contains(lowerText, "sold") {
				if hasBanned {
					return model.StatusSold, "Продан и заблокирован на Fragment (Sold / BANNED)"
				}
				return model.StatusSold, "Продан на Fragment (Sold)"
			}
			if strings.Contains(lowerText, "unavailable") {
				return model.StatusAvailable, "Fragment: не выставлен (Unavailable)"
			}
		}
	}

	if hasBanned {
		return model.StatusBlocked, "Заблокирован на Fragment (BANNED)"
	}

	snippet := compactSnippet(fallbackScope, 120)
	if snippet == "" {
		return model.StatusUnknown, "unrecognized Fragment response"
	}
	return model.StatusUnknown, snippet
}

func cleanHTMLText(s string) string {
	stripped := reTags.ReplaceAllString(s, " ")
	unescaped := html.UnescapeString(stripped)
	return strings.TrimSpace(reWhitespace.ReplaceAllString(unescaped, " "))
}

func compactSnippet(s string, maxChars int) string {
	cleaned := cleanHTMLText(s)
	runes := []rune(cleaned)
	if len(runes) <= maxChars {
		return cleaned
	}
	return strings.TrimSpace(string(runes[:maxChars])) + "..."
}

// IsFragmentBannedDetails reports whether a CheckResult details string
// indicates the username is explicitly banned on Fragment.
func IsFragmentBannedDetails(details string) bool {
	lower := strings.ToLower(details)
	return strings.Contains(lower, "(banned)") ||
		strings.Contains(lower, "banned on fragment") ||
		strings.Contains(lower, "sold / banned")
}
