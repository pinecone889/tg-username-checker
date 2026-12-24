package fragment

import (
	"strings"
	"testing"
)

func TestParseFragmentNFTResponse(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		username   string
		body       string
		wantStatus string
		wantSub    string
	}{
		{
			name:       "404 absent",
			status:     404,
			username:   "zqxwvk94821m",
			body:       `not found`,
			wantStatus: "ABSENT",
			wantSub:    "не выпущен",
		},
		{
			name:       "200 valid name match",
			status:     200,
			username:   "news",
			body:       `{"name":"@news","description":"Telegram username"}`,
			wantStatus: "MINTED",
			wantSub:    "коллекционный TON NFT",
		},
		{
			name:       "200 valid fragment image ref",
			status:     200,
			username:   "crypto",
			body:       `{"name":"other","image":"https://nft.fragment.com/username/crypto.webp"}`,
			wantStatus: "MINTED",
		},
		{
			name:       "200 junk html fails closed as unknown",
			status:     200,
			username:   "free",
			body:       `<html><body>captive portal</body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "captive portal",
		},
		{
			name:       "200 unrelated json fails closed as unknown",
			status:     200,
			username:   "free",
			body:       `{"ok":true}`,
			wantStatus: "UNKNOWN",
		},
		{
			name:       "200 cloudflare blocked",
			status:     200,
			username:   "free",
			body:       `<div class="cf-turnstile"></div>`,
			wantStatus: "BLOCKED",
			wantSub:    "Cloudflare",
		},
		{
			name:       "429 rate limited",
			status:     429,
			username:   "free",
			body:       `rate limited`,
			wantStatus: "RATE_LIMITED",
		},
		{
			name:       "403 blocked",
			status:     403,
			username:   "free",
			body:       `forbidden`,
			wantStatus: "BLOCKED",
		},
		{
			name:       "500 error",
			status:     500,
			username:   "free",
			body:       `err`,
			wantStatus: "ERROR",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := ParseFragmentNFTResponse(tc.status, tc.body, tc.username)
			if got != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", got, tc.wantStatus, sum)
			}
			if tc.wantSub != "" && !strings.Contains(sum, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", sum, tc.wantSub)
			}
		})
	}
}
