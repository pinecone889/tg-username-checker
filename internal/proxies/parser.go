package proxies

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

// NormalizeDefaultScheme normalizes the default proxy scheme to one of the
// supported schemes ("http", "https", "socks4", "socks5"), falling back to "http".
func NormalizeDefaultScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "https":
		return "https"
	case "socks4":
		return "socks4"
	case "socks5":
		return "socks5"
	default:
		return "http"
	}
}

// EntryKey returns a unique canonical key for a proxy entry without exposing credentials in Display.
func EntryKey(p *model.ProxyEntry) string {
	if p == nil {
		return ""
	}
	if p.Raw != "" {
		return p.Raw
	}
	return buildCanonicalRaw(p.Scheme, p.Host, p.Port, p.Username, p.Password)
}

// ParseList parses a mixed-format proxy list, validates and filters unsafe hosts,
// masks credentials in Display, and deduplicates entries by canonical key.
func ParseList(raw string, defaultScheme string) (entries []model.ProxyEntry, rejected int, duplicates int) {
	defScheme := NormalizeDefaultScheme(defaultScheme)
	seen := make(map[string]struct{})

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		cleaned := stripLineComment(line)
		if cleaned == "" {
			continue
		}

		entry, ok := parseLine(cleaned, defScheme)
		if !ok {
			rejected++
			continue
		}

		if _, exists := seen[entry.Raw]; exists {
			duplicates++
			continue
		}
		seen[entry.Raw] = struct{}{}
		entries = append(entries, entry)
	}

	return entries, rejected, duplicates
}

// stripLineComment trims whitespace and removes full-line or whitespace-preceded inline `#` comments,
// preserving `#` characters that appear directly inside proxy passwords (e.g. user:p#ss@host:port).
func stripLineComment(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}

	prevSpace := false
	for i, r := range s {
		if r == '#' && prevSpace {
			return strings.TrimSpace(s[:i])
		}
		prevSpace = unicode.IsSpace(r)
	}
	return s
}

func parseLine(line string, defaultScheme string) (model.ProxyEntry, bool) {
	scheme := defaultScheme
	rest := line
	hasExplicitScheme := false

	if idx := strings.Index(rest, "://"); idx != -1 {
		scheme = strings.ToLower(strings.TrimSpace(rest[:idx]))
		rest = rest[idx+3:]
		hasExplicitScheme = true
	}

	if !isSupportedScheme(scheme) {
		return model.ProxyEntry{}, false
	}

	// Reject paths/queries/fragments after authority when an explicit scheme is present?
	// Trim a single trailing "/" cleanly; reject unexpected path segments.
	if hasExplicitScheme {
		if slash := strings.IndexAny(rest, "/?"); slash != -1 {
			if rest[slash:] == "/" {
				rest = rest[:slash]
			} else {
				// Only check after last '@' so passwords containing '/' or '?' are preserved.
				at := strings.LastIndex(rest, "@")
				if slash > at {
					return model.ProxyEntry{}, false
				}
			}
		}
	}

	if rest == "" {
		return model.ProxyEntry{}, false
	}

	var (
		user string
		pass string
		host string
		port int
		ok   bool
	)

	if at := strings.LastIndex(rest, "@"); at != -1 {
		userInfo := rest[:at]
		hostPort := rest[at+1:]
		user, pass = splitUserInfo(userInfo, hasExplicitScheme)
		host, port, ok = parseHostPort(hostPort)
		if !ok {
			return model.ProxyEntry{}, false
		}
	} else {
		host, port, user, pass, ok = parseHostPortOrQuad(rest, hasExplicitScheme)
		if !ok {
			return model.ProxyEntry{}, false
		}
	}

	normHost, ok := validateHost(host)
	if !ok || port < 1 || port > 65535 {
		return model.ProxyEntry{}, false
	}

	hasAuth := user != "" || pass != ""
	canonicalRaw := buildCanonicalRaw(scheme, normHost, port, user, pass)
	display := buildMaskedDisplay(scheme, normHost, port, hasAuth)

	return model.ProxyEntry{
		Raw:      canonicalRaw,
		Scheme:   scheme,
		Host:     normHost,
		Port:     port,
		Username: user,
		Password: pass,
		Display:  display,
	}, true
}

func isSupportedScheme(scheme string) bool {
	switch scheme {
	case "http", "https", "socks4", "socks5":
		return true
	default:
		return false
	}
}

func splitUserInfo(userInfo string, unescape bool) (string, string) {
	var user, pass string
	if colon := strings.Index(userInfo, ":"); colon != -1 {
		user = userInfo[:colon]
		pass = userInfo[colon+1:]
	} else {
		user = userInfo
	}
	if unescape {
		if u, err := url.PathUnescape(user); err == nil {
			user = u
		}
		if p, err := url.PathUnescape(pass); err == nil {
			pass = p
		}
	}
	return user, pass
}

func parseHostPort(s string) (host string, port int, ok bool) {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", 0, false
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end == -1 || end+1 >= len(s) || s[end+1] != ':' {
			return "", 0, false
		}
		host = s[1:end]
		portStr := s[end+2:]
		p, ok := parsePort(portStr)
		return host, p, ok
	}

	colon := strings.LastIndex(s, ":")
	if colon == -1 {
		return "", 0, false
	}
	// Reject unbracketed IPv6 literals with multiple colons.
	if strings.Count(s, ":") > 1 {
		return "", 0, false
	}
	host = s[:colon]
	p, ok := parsePort(s[colon+1:])
	return host, p, ok
}

func parseHostPortOrQuad(s string, hasExplicitScheme bool) (host string, port int, user string, pass string, ok bool) {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", 0, "", "", false
	}

	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end == -1 || end+1 >= len(s) || s[end+1] != ':' {
			return "", 0, "", "", false
		}
		host = s[1:end]
		after := s[end+2:]
		parts := strings.SplitN(after, ":", 3)
		p, pok := parsePort(parts[0])
		if !pok {
			return "", 0, "", "", false
		}
		if len(parts) == 1 {
			return host, p, "", "", true
		}
		if hasExplicitScheme || len(parts) < 3 {
			return "", 0, "", "", false
		}
		return host, p, parts[1], parts[2], true
	}

	colons := strings.Count(s, ":")
	if colons == 1 {
		h, p, pok := parseHostPort(s)
		return h, p, "", "", pok
	}

	if colons >= 3 && !hasExplicitScheme {
		parts := strings.SplitN(s, ":", 4)
		p, pok := parsePort(parts[1])
		if !pok {
			return "", 0, "", "", false
		}
		return parts[0], p, parts[2], parts[3], true
	}

	return "", 0, "", "", false
}

func parsePort(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func validateHost(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", false
	}

	// Reject localhost aliases including trailing dot.
	if h == "localhost" || h == "localhost." ||
		strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".localhost.") {
		return "", false
	}

	// Try IP address parsing first (handles IPv4, IPv6, and IPv4-mapped IPv6).
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		if isDisallowedAddr(addr) || isDisallowedAddr(addr.Unmap()) {
			return "", false
		}
		return addr.String(), true
	}

	// Reject hosts containing disallowed characters or IPv6-like colons/brackets.
	if strings.ContainsAny(h, " \t\r\n/\\?#@:[]") {
		return "", false
	}

	// Reject malformed dotted-quad / numeric-only IPv4 literals (e.g. 999.999.999.999).
	if isDigitsAndDots(h) {
		return "", false
	}

	// Validate DNS hostname labels.
	trimmed := strings.TrimSuffix(h, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return "", false
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}

	// Reject non-canonical numeric/octal/hex IPv4 forms (e.g. 0x7f000001, 0x7f.0.0.1,
	// 0177.0.0.1, 2130706433, 127.1, 0xa9fea9fe) that bypass netip.ParseAddr.
	if allNumericLabels(labels) {
		return "", false
	}

	return h, true
}

func allNumericLabels(labels []string) bool {
	if len(labels) == 0 {
		return false
	}
	for _, label := range labels {
		if _, err := strconv.ParseUint(label, 0, 64); err != nil {
			return false
		}
	}
	return true
}

func isDisallowedAddr(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast()
}

func isDigitsAndDots(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || c == '.') {
			return false
		}
	}
	return true
}

func buildCanonicalRaw(scheme, host string, port int, user, pass string) string {
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	if user == "" && pass == "" {
		return fmt.Sprintf("%s://%s", scheme, hostPort)
	}
	var userInfo string
	if pass != "" {
		userInfo = url.UserPassword(user, pass).String()
	} else {
		userInfo = url.User(user).String()
	}
	return fmt.Sprintf("%s://%s@%s", scheme, userInfo, hostPort)
}

func buildMaskedDisplay(scheme, host string, port int, hasAuth bool) string {
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	if hasAuth {
		return fmt.Sprintf("%s://***@%s", scheme, hostPort)
	}
	return fmt.Sprintf("%s://%s", scheme, hostPort)
}
