package fragment

import "strings"

const reservedTelegramDetails = "Зарезервированный системный юзернейм Telegram (reserved) — недоступен для обычной регистрации"

// reservedTelegramUsernames contains well-known Telegram system, security,
// official brand handles, and official core.telegram.org/api/links reserved
// t.me routing keywords (4+ chars) that Telegram reserves internally without
// exposing a public profile on t.me or listing on Fragment.
var reservedTelegramUsernames = map[string]struct{}{
	"abuse":         {},
	"account":       {},
	"addlist":       {},
	"addstickers":   {},
	"admin":         {},
	"administrator": {},
	"auth":          {},
	"botfather":     {},
	"bugs":          {},
	"call":          {},
	"confirmphone":  {},
	"contact":       {},
	"dmca":          {},
	"fragment":      {},
	"giftcode":      {},
	"help":          {},
	"joinchat":      {},
	"login":         {},
	"mtproto":       {},
	"notifications": {},
	"official":      {},
	"passport":      {},
	"phishing":      {},
	"premium":       {},
	"press":         {},
	"profile":       {},
	"scam":          {},
	"security":      {},
	"setlanguage":   {},
	"settings":      {},
	"share":         {},
	"socks":         {},
	"spam":          {},
	"spambot":       {},
	"support":       {},
	"system":        {},
	"tdlib":         {},
	"telegram":      {},
	"terms":         {},
	"ton":           {},
	"verify":        {},
	"wallet":        {},
}

// IsReservedTelegramUsername reports whether username is in the curated
// Telegram system/security/brand reserved handle set.
func IsReservedTelegramUsername(username string) bool {
	normalized := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	if normalized == "" {
		return false
	}
	_, ok := reservedTelegramUsernames[normalized]
	return ok
}

// IsTelegramReservedDetails reports whether a CheckResult details string
// indicates a locally caught Telegram reserved/system handle.
func IsTelegramReservedDetails(details string) bool {
	lower := strings.ToLower(details)
	return strings.Contains(lower, "(reserved)") ||
		strings.Contains(lower, "зарезервированный системный юзернейм")
}

// IsNonRetryableBlockedDetails reports whether a StatusBlocked result is a
// deterministic domain outcome (Fragment BANNED or Telegram reserved handle)
// that must neither be retried nor quarantine healthy proxies.
func IsNonRetryableBlockedDetails(details string) bool {
	return IsFragmentBannedDetails(details) || IsTelegramReservedDetails(details)
}
