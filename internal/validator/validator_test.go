package validator

import (
	"reflect"
	"strings"
	"testing"
)

func TestCleanInput(t *testing.T) {
	raw := "  @Durov, news; @durov\n\nCRYPTO\t@abcd ,  ;  "
	got := CleanInput(raw)
	want := []string{"durov", "news", "crypto", "abcd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CleanInput() = %v, want %v", got, want)
	}

	if gotEmpty := CleanInput("  , ; \n\t  @ "); len(gotEmpty) != 0 {
		t.Fatalf("expected empty slice, got %v", gotEmpty)
	}
}

func TestValidateBoundaries(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		include4Char bool
		wantValid    bool
		wantFourChar bool
		wantNote     bool
		wantUser     string
		reasonSub    string
	}{
		{name: "valid 5 chars", input: "abcde", include4Char: false, wantValid: true, wantUser: "abcde"},
		{name: "valid uppercase with at", input: " @Durov ", include4Char: false, wantValid: true, wantUser: "durov"},
		{name: "valid with single underscore and digits", input: "a_b9c", include4Char: false, wantValid: true, wantUser: "a_b9c"},
		{name: "valid 32 chars", input: "a" + strings.Repeat("b", 31), include4Char: false, wantValid: true, wantUser: "a" + strings.Repeat("b", 31)},
		{name: "invalid 33 chars", input: "a" + strings.Repeat("b", 32), include4Char: false, wantValid: false, reasonSub: "too long"},
		{name: "4 chars rejected when disabled", input: "abcd", include4Char: false, wantValid: false, reasonSub: "4 chars"},
		{name: "4 chars allowed when enabled", input: "abcd", include4Char: true, wantValid: true, wantFourChar: true, wantNote: true, wantUser: "abcd"},
		{name: "4 chars with internal underscore allowed", input: "a_b9", include4Char: true, wantValid: true, wantFourChar: true, wantNote: true, wantUser: "a_b9"},
		{name: "3 chars rejected even with include4Char", input: "abc", include4Char: true, wantValid: false, reasonSub: "too short"},
		{name: "empty rejected", input: "   ", include4Char: true, wantValid: false, reasonSub: "empty"},
		{name: "digit start rejected", input: "1abcd", include4Char: false, wantValid: false, reasonSub: "digit"},
		{name: "digit start 4char rejected", input: "9abc", include4Char: true, wantValid: false, reasonSub: "digit"},
		{name: "leading underscore rejected", input: "_abcd", include4Char: false, wantValid: false, reasonSub: "start with '_'"},
		{name: "trailing underscore rejected", input: "abcd_", include4Char: false, wantValid: false, reasonSub: "end with '_'"},
		{name: "trailing underscore 4char rejected", input: "abc_", include4Char: true, wantValid: false, reasonSub: "end with '_'"},
		{name: "double underscore rejected", input: "ab__cd", include4Char: false, wantValid: false, reasonSub: "__"},
		{name: "double underscore 4char rejected", input: "a__b", include4Char: true, wantValid: false, reasonSub: "__"},
		{name: "hyphen rejected", input: "ab-cd", include4Char: false, wantValid: false, reasonSub: "invalid characters"},
		{name: "dot rejected", input: "ab.cd", include4Char: false, wantValid: false, reasonSub: "invalid characters"},
		{name: "non-ascii rejected", input: "дуров", include4Char: false, wantValid: false, reasonSub: "invalid characters"},
		{name: "double at rejected", input: "@@durov", include4Char: false, wantValid: false, reasonSub: "invalid characters"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Validate(tc.input, tc.include4Char)
			if got.Valid != tc.wantValid {
				t.Fatalf("Valid = %v, want %v (reason=%q)", got.Valid, tc.wantValid, got.Reason)
			}
			if got.IsFourChar != tc.wantFourChar {
				t.Fatalf("IsFourChar = %v, want %v", got.IsFourChar, tc.wantFourChar)
			}
			if tc.wantNote && got.Note != FourCharNote {
				t.Fatalf("Note = %q, want %q", got.Note, FourCharNote)
			}
			if !tc.wantNote && got.Note != "" {
				t.Fatalf("expected empty Note, got %q", got.Note)
			}
			if tc.wantUser != "" && got.Username != tc.wantUser {
				t.Fatalf("Username = %q, want %q", got.Username, tc.wantUser)
			}
			if !tc.wantValid && tc.reasonSub != "" && !strings.Contains(strings.ToLower(got.Reason), strings.ToLower(tc.reasonSub)) {
				t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.reasonSub)
			}
		})
	}
}
