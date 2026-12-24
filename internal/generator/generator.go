package generator

import (
	"math/rand/v2"
	"strings"

	"github.com/pinecone889/tg-username-checker/internal/model"
	"github.com/pinecone889/tg-username-checker/internal/validator"
)

const (
	defaultVowels     = "aeiou"
	defaultConsonants = "bcdfghjklmnpqrstvwxyz"
	defaultDigits     = "0123456789"

	defaultCount     = 200
	maxGenerateCount = 5000
	maxUsernameLen   = 32
	minFreeLen       = 5
	minFragLen       = 4
	maxTotalAttempts = 100000
	maxStaleAttempts = 4000
)

type charPools struct {
	vowels     []byte
	consonants []byte
	digits     []byte
	hasUnder   bool
}

// Generate procedurally builds valid, unique Telegram usernames matching cfg.
// When cfg.SkipChecked is true and skipFn != nil, already-checked candidates
// are skipped and counted once in skippedChecked.
func Generate(cfg model.GeneratorConfig, skipFn func(string) bool) (usernames []string, skippedChecked int) {
	prefix := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cfg.Prefix), "@"))
	suffix := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cfg.Suffix), "@"))
	style := strings.ToLower(strings.TrimSpace(cfg.Style))
	if style != "cv" && style != "vc" && style != "mixed" {
		style = "cv"
	}

	count := cfg.Count
	if count <= 0 {
		count = defaultCount
	}
	if count > maxGenerateCount {
		count = maxGenerateCount
	}

	minLen := cfg.MinLen
	if minLen <= 0 {
		if cfg.Include4Char {
			minLen = minFragLen
		} else {
			minLen = minFreeLen
		}
	}
	if !cfg.Include4Char && minLen < minFreeLen {
		minLen = minFreeLen
	}
	if minLen < minFragLen {
		minLen = minFragLen
	}
	if minLen > maxUsernameLen {
		minLen = maxUsernameLen
	}

	maxLen := cfg.MaxLen
	if maxLen <= 0 {
		maxLen = 6
	}
	if maxLen < minLen {
		maxLen = minLen
	}
	if maxLen > maxUsernameLen {
		maxLen = maxUsernameLen
	}

	affixLen := len(prefix) + len(suffix)
	if affixLen > maxLen {
		return nil, 0
	}
	if affixLen > minLen {
		minLen = affixLen
	}

	pools := buildPools(cfg.Alphabet, cfg.IncludeDigits, cfg.IncludeUnderscore)

	usernames = make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	skippedSeen := make(map[string]struct{})

	maxAttempts := count * 60
	if maxAttempts < 2000 {
		maxAttempts = 2000
	}
	if maxAttempts > maxTotalAttempts {
		maxAttempts = maxTotalAttempts
	}

	stale := 0
	for attempt := 0; attempt < maxAttempts && len(usernames) < count && stale < maxStaleAttempts; attempt++ {
		targetLen := minLen
		if maxLen > minLen {
			targetLen = minLen + rand.IntN(maxLen-minLen+1)
		}
		midLen := targetLen - affixLen

		cand := buildCandidate(prefix, suffix, midLen, style, cfg.IncludeDigits, cfg.IncludeUnderscore, pools)
		vr := validator.Validate(cand, cfg.Include4Char)
		if !vr.Valid {
			stale++
			continue
		}
		u := vr.Username
		if _, dup := seen[u]; dup {
			stale++
			continue
		}
		if _, skipDup := skippedSeen[u]; skipDup {
			stale++
			continue
		}

		if cfg.SkipChecked && skipFn != nil && skipFn(u) {
			skippedSeen[u] = struct{}{}
			skippedChecked++
			stale++
			continue
		}

		seen[u] = struct{}{}
		usernames = append(usernames, u)
		stale = 0
	}

	return usernames, skippedChecked
}

func buildPools(rawAlphabet string, includeDigits, includeUnderscore bool) charPools {
	p := charPools{}
	alpha := strings.ToLower(strings.TrimSpace(rawAlphabet))

	if alpha == "" {
		p.vowels = []byte(defaultVowels)
		p.consonants = []byte(defaultConsonants)
		if includeDigits {
			p.digits = []byte(defaultDigits)
		}
		p.hasUnder = includeUnderscore
		return p
	}

	seen := make(map[byte]struct{}, len(alpha))
	var letters []byte
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		switch {
		case c >= 'a' && c <= 'z':
			letters = append(letters, c)
			if isVowel(c) {
				p.vowels = append(p.vowels, c)
			} else {
				p.consonants = append(p.consonants, c)
			}
		case c >= '0' && c <= '9':
			p.digits = append(p.digits, c)
		case c == '_':
			p.hasUnder = true
		}
	}

	// Ensure alternating generator always has non-empty vowel/consonant pools.
	if len(letters) > 0 {
		if len(p.vowels) == 0 {
			p.vowels = append([]byte(nil), letters...)
		}
		if len(p.consonants) == 0 {
			p.consonants = append([]byte(nil), letters...)
		}
	} else {
		p.vowels = []byte(defaultVowels)
		p.consonants = []byte(defaultConsonants)
	}

	if includeDigits && len(p.digits) == 0 {
		p.digits = []byte(defaultDigits)
	}
	if includeUnderscore {
		p.hasUnder = true
	}
	return p
}

func isVowel(c byte) bool {
	return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u'
}

func buildCandidate(
	prefix, suffix string,
	midLen int,
	style string,
	includeDigits, includeUnderscore bool,
	pools charPools,
) string {
	if midLen <= 0 {
		return prefix + suffix
	}

	startVowel := style == "vc"
	if style == "mixed" {
		startVowel = rand.IntN(2) == 1
	}

	buf := make([]byte, midLen)
	usedUnderscore := strings.Contains(prefix, "_") || strings.Contains(suffix, "_")

	// Pick at most one optional interior underscore position when enabled.
	underPos := -1
	if includeUnderscore && pools.hasUnder && !usedUnderscore && rand.IntN(4) == 0 {
		minPos := 0
		if prefix == "" {
			minPos = 1
		}
		maxPos := midLen - 1
		if suffix == "" {
			maxPos = midLen - 2
		}
		if maxPos >= minPos {
			underPos = minPos + rand.IntN(maxPos-minPos+1)
		}
	}

	for i := 0; i < midLen; i++ {
		if i == underPos {
			buf[i] = '_'
			continue
		}

		if includeDigits && len(pools.digits) > 0 && (i > 0 || prefix != "") && rand.IntN(6) == 0 {
			buf[i] = pools.digits[rand.IntN(len(pools.digits))]
			continue
		}

		useVowel := startVowel
		if i%2 == 1 {
			useVowel = !startVowel
		}
		if useVowel {
			buf[i] = pools.vowels[rand.IntN(len(pools.vowels))]
		} else {
			buf[i] = pools.consonants[rand.IntN(len(pools.consonants))]
		}
	}

	return prefix + string(buf) + suffix
}
