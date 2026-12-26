package fragment

import (
	"strings"
	"testing"
)

func TestParseFragmentOwnersResponse(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus string
		wantSub    string
	}{
		{
			name:       "ok true means historical auction/NFT SOLD",
			status:     200,
			body:       `{"ok":true,"body":"<tr><td>Transferred</td></tr>"}`,
			wantStatus: "SOLD",
		},
		{
			name:       "auction invalid means ORACLE_BLOCKED",
			status:     200,
			body:       `{"error":"Auction invalid"}`,
			wantStatus: "ORACLE_BLOCKED",
			wantSub:    "Auction invalid",
		},
		{
			name:       "auction not found means EMPTY",
			status:     200,
			body:       `{"error":"Auction not found"}`,
			wantStatus: "EMPTY",
		},
		{
			name:       "bad request means SESSION_EXPIRED",
			status:     200,
			body:       `{"error":"Bad request"}`,
			wantStatus: "SESSION_EXPIRED",
		},
		{
			name:       "429 rate limited",
			status:     429,
			body:       `too many`,
			wantStatus: "RATE_LIMITED",
		},
		{
			name:       "403 cloudflare blocked",
			status:     403,
			body:       `<div class="cf-turnstile"></div>`,
			wantStatus: "BLOCKED",
			wantSub:    "Cloudflare",
		},
		{
			name:       "302 redirect fails closed as ERROR",
			status:     302,
			body:       ``,
			wantStatus: "ERROR",
			wantSub:    "302",
		},
		{
			name:       "malformed html fails closed as UNKNOWN",
			status:     200,
			body:       `<html><body>captive portal</body></html>`,
			wantStatus: "UNKNOWN",
		},
		{
			name:       "unexpected json fails closed as UNKNOWN",
			status:     200,
			body:       `{"ok":false}`,
			wantStatus: "UNKNOWN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := ParseFragmentOwnersResponse(tc.status, tc.body, "slice")
			if got != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", got, tc.wantStatus, sum)
			}
			if tc.wantSub != "" && !strings.Contains(sum, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", sum, tc.wantSub)
			}
		})
	}
}

func TestParseFragmentOfferOracleResponse(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus string
		wantSub    string
	}{
		{
			name:       "req_id present means TAKEN",
			status:     200,
			body:       `{"req_id":"tr8tqRzfJYtdu9JJaQzJdCZQ","min_fee":"1"}`,
			wantStatus: "TAKEN",
		},
		{
			name:       "numeric min_fee alone means TAKEN",
			status:     200,
			body:       `{"min_fee":5}`,
			wantStatus: "TAKEN",
		},
		{
			name:       "username invalid means ORACLE_BLOCKED",
			status:     200,
			body:       `{"error":"Username invalid"}`,
			wantStatus: "ORACLE_BLOCKED",
			wantSub:    "Username invalid",
		},
		{
			name:       "html-escaped cannot make offer means EMPTY",
			status:     200,
			body:       `{"error":"You can&#39;t make an offer for this username at the moment."}`,
			wantStatus: "EMPTY",
		},
		{
			name:       "bad request means SESSION_EXPIRED",
			status:     200,
			body:       `{"error":"Bad request"}`,
			wantStatus: "SESSION_EXPIRED",
		},
		{
			name:       "503 blocked",
			status:     503,
			body:       `unavailable`,
			wantStatus: "BLOCKED",
		},
		{
			name:       "302 redirect fails closed as ERROR",
			status:     302,
			body:       ``,
			wantStatus: "ERROR",
		},
		{
			name:       "empty min_fee string and empty error fails closed as UNKNOWN",
			status:     200,
			body:       `{"req_id":"","min_fee":""}`,
			wantStatus: "UNKNOWN",
		},
		{
			name:       "unexpected error string fails closed as UNKNOWN",
			status:     200,
			body:       `{"error":"Something unexpected"}`,
			wantStatus: "UNKNOWN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := ParseFragmentOfferOracleResponse(tc.status, tc.body, "cloud")
			if got != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", got, tc.wantStatus, sum)
			}
			if tc.wantSub != "" && !strings.Contains(sum, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", sum, tc.wantSub)
			}
		})
	}
}

func TestIsNonRetryableBlockedDetailsOracleSeparation(t *testing.T) {
	// Deterministic domain blocks MUST be non-retryable.
	nonRetryable := []string{
		"Заблокирован на Fragment (BANNED)",
		reservedTelegramDetails,
		oracleStage6BlockedDetails,
		oracleStage7BlockedDetails,
	}
	for _, d := range nonRetryable {
		if !IsNonRetryableBlockedDetails(d) {
			t.Errorf("expected non-retryable for %q", d)
		}
	}

	// Transport/Cloudflare HTTP 403/503 blocks during ANY stage MUST remain retryable.
	retryable := []string{
		"HTTP 403 (Cloudflare challenge)",
		"Stage 5 (Fragment Peer API): HTTP 403 (Cloudflare challenge)",
		"Stage 6 (Fragment Owners History): HTTP 403 (Cloudflare challenge)",
		"Stage 6 (Fragment Owners History): HTTP 503",
		"Stage 7 (Fragment Offer Check): HTTP 403 (Cloudflare challenge)",
		"Stage 7 (Fragment Offer Check): Cloudflare challenge",
	}
	for _, d := range retryable {
		if IsFragmentOracleBlockedDetails(d) {
			t.Errorf("transport block %q must NOT match IsFragmentOracleBlockedDetails", d)
		}
		if IsNonRetryableBlockedDetails(d) {
			t.Errorf("transport block %q must remain retryable", d)
		}
	}
}
