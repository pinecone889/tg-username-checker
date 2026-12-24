package validator

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const (
	// FourCharNote warns that 4-character usernames are Fragment-only.
	FourCharNote = "Только аукцион/покупка на Fragment — бесплатная регистрация 4-символьных в Telegram невозможна"

	maxUsernameLen     = 32
	minFreeUsernameLen = 5
	minFragUsernameLen = 4
)

var (
	reFree     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{3,30}[a-zA-Z0-9]$`)
	reFourChar = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{2}[a-zA-Z0-9]$`)
	reAllowed  = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
)

// ValidationResult describes whether a candidate username satisfies Telegram rules.
type ValidationResult struct {
	Username   string `json:"username"`
	Valid      bool   `json:"valid"`
	IsFourChar bool   `json:"is_four_char"`
	Reason     string `json:"reason"`
	Note       string `json:"note"`
}

// CleanInput splits raw text on whitespace, commas, and semicolons, trims a
// leading '@', lowercases, drops empty tokens, and deduplicates preserving order.
func CleanInput(raw string) []string {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';'
	})
	if len(tokens) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tok), "@"))
		if u == "" {
			continue
		}
		if _, exists := seen[u]; exists {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

// Validate checks a single username against Telegram username rules.
// When include4Char is true, valid 4-character usernames are accepted with
// IsFourChar set and a Fragment-only auction note attached.
func Validate(username string, include4Char bool) ValidationResult {
	u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	res := ValidationResult{Username: u}

	if u == "" {
		res.Reason = "empty username"
		return res
	}
	if !reAllowed.MatchString(u) {
		res.Reason = "contains invalid characters (only ASCII letters, digits, and '_' allowed)"
		return res
	}
	if len(u) > maxUsernameLen {
		res.Reason = fmt.Sprintf("too long (%d chars, max %d)", len(u), maxUsernameLen)
		return res
	}
	if u[0] >= '0' && u[0] <= '9' {
		res.Reason = "must not start with a digit"
		return res
	}
	if u[0] == '_' {
		res.Reason = "must not start with '_'"
		return res
	}
	if u[len(u)-1] == '_' {
		res.Reason = "must not end with '_'"
		return res
	}
	if strings.Contains(u, "__") {
		res.Reason = "must not contain consecutive underscores '__'"
		return res
	}

	if len(u) == minFragUsernameLen {
		if !include4Char {
			res.Reason = "too short (4 chars; enable include_4char for Fragment-only usernames)"
			return res
		}
		if !reFourChar.MatchString(u) {
			res.Reason = "does not match 4-char Fragment username rules"
			return res
		}
		res.Valid = true
		res.IsFourChar = true
		res.Note = FourCharNote
		return res
	}

	if len(u) < minFragUsernameLen {
		if include4Char {
			res.Reason = fmt.Sprintf("too short (%d chars, min %d)", len(u), minFragUsernameLen)
		} else {
			res.Reason = fmt.Sprintf("too short (%d chars, min %d)", len(u), minFreeUsernameLen)
		}
		return res
	}

	if !reFree.MatchString(u) {
		res.Reason = "does not match Telegram username rules"
		return res
	}
	res.Valid = true
	return res
}
