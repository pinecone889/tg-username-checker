package generator

import (
	"strings"
	"testing"

	"github.com/pinecone889/tg-username-checker/internal/model"
	"github.com/pinecone889/tg-username-checker/internal/validator"
)

func TestGenerate_DefaultsAndConstraints(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen:            5,
		MaxLen:            8,
		Count:             100,
		Style:             "mixed",
		Prefix:            "ab",
		Suffix:            "z",
		IncludeDigits:     true,
		IncludeUnderscore: true,
		Include4Char:      false,
	}
	names, skipped := Generate(cfg, nil)
	if skipped != 0 {
		t.Fatalf("skipped = %d, want 0", skipped)
	}
	if len(names) != 100 {
		t.Fatalf("len(names) = %d, want 100", len(names))
	}
	seen := make(map[string]struct{}, len(names))
	for _, u := range names {
		if !strings.HasPrefix(u, "ab") || !strings.HasSuffix(u, "z") {
			t.Fatalf("username %q violates prefix/suffix", u)
		}
		if len(u) < 5 || len(u) > 8 {
			t.Fatalf("username %q length %d outside [5,8]", u, len(u))
		}
		if !validator.Validate(u, false).Valid {
			t.Fatalf("generated invalid username %q", u)
		}
		if _, dup := seen[u]; dup {
			t.Fatalf("duplicate username %q", u)
		}
		seen[u] = struct{}{}
	}
}

func TestGenerate_FourCharAndSkipFn(t *testing.T) {
	// Small alphabet so skipFn deterministically gets hit.
	checked := map[string]bool{
		"baba": true,
		"babe": true,
		"beba": true,
	}
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        20,
		Style:        "cv",
		Alphabet:     "abem",
		Include4Char: true,
		SkipChecked:  true,
	}
	names, skipped := Generate(cfg, func(u string) bool {
		return checked[u]
	})
	if len(names) == 0 {
		t.Fatal("expected generated 4-char usernames")
	}
	if skipped == 0 {
		t.Fatal("expected skipFn to skip at least one already-checked username")
	}
	for _, u := range names {
		if len(u) != 4 {
			t.Fatalf("expected len 4, got %q", u)
		}
		if checked[u] {
			t.Fatalf("returned checked username %q", u)
		}
		vr := validator.Validate(u, true)
		if !vr.Valid || !vr.IsFourChar {
			t.Fatalf("expected valid 4-char username, got %+v", vr)
		}
	}
}

func TestGenerate_ExhaustedSpaceTerminates(t *testing.T) {
	// Only consonants/vowels that can form a tiny number of 4-char strings.
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        500,
		Style:        "cv",
		Alphabet:     "ab",
		Include4Char: true,
	}
	names, _ := Generate(cfg, nil)
	if len(names) == 0 || len(names) > 16 {
		t.Fatalf("unexpected count for exhausted alphabet: %d (%v)", len(names), names)
	}
}

func TestGenerate_AffixLongerThanMaxReturnsEmpty(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen: 5,
		MaxLen: 6,
		Prefix: "abcd",
		Suffix: "efg",
		Count:  10,
	}
	names, skipped := Generate(cfg, nil)
	if len(names) != 0 || skipped != 0 {
		t.Fatalf("expected empty result, got %v (skipped=%d)", names, skipped)
	}
}

func TestGenerate_ClampsCountAndMinLenWithout4Char(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        10,
		Include4Char: false,
	}
	names, _ := Generate(cfg, nil)
	if len(names) != 10 {
		t.Fatalf("len(names) = %d, want 10", len(names))
	}
	for _, u := range names {
		if len(u) < 5 {
			t.Fatalf("expected min length clamped to 5 when Include4Char=false, got %q", u)
		}
	}
}
