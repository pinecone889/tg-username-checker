package fragment

import "strings"

const reservedTelegramDetails = "Зарезервированный системный юзернейм Telegram (reserved) — недоступен для обычной регистрации"

// reservedTelegramUsernames contains well-known Telegram system, security, and
// official brand handles that Telegram reserves internally without exposing any
// public profile on t.me or listing on Fragment (which would otherwise look
// identical to free usernames in accountless checks).
var reservedTelegramUsernames = map[string]struct{}{
	"abuse":         {},
	"admin":         {},
	"administrator": {},
	"botfather":     {},
	"dmca":          {},
	"fragment":      {},
	"login":         {},
	"mtproto":       {},
	"notifications": {},
	"official":      {},
	"phishing":      {},
	"premium":       {},
	"scam":          {},
	"security":      {},
	"settings":      {},
	"spam":          {},
	"spambot":       {},
	"support":       {},
	"system":        {},
	"tdlib":         {},
	"telegram":      {},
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
