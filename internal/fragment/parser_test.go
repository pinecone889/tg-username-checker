package fragment

import (
	"strings"
	"testing"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

func TestParseResponse_HTTPAndCloudflarePreChecks(t *testing.T) {
	// HTTP status takes precedence even when body looks like valid Fragment HTML.
	availHTML := `<span class="tm-section-header-status tm-status-avail">Available</span>`

	if st, _ := ParseResponse(429, "https://fragment.com/username/testu", availHTML, "testu", false); st != model.StatusRateLimited {
		t.Fatalf("429 -> %v, want RATE_LIMITED", st)
	}
	if st, det := ParseResponse(403, "https://fragment.com/username/testu", availHTML, "testu", false); st != model.StatusBlocked || !strings.Contains(det, "403") {
		t.Fatalf("403 -> (%v, %q), want BLOCKED", st, det)
	}
	if st, det := ParseResponse(503, "https://fragment.com/username/testu", "cf-browser-verification", "testu", false); st != model.StatusBlocked || !strings.Contains(det, "Cloudflare") {
		t.Fatalf("503 CF -> (%v, %q), want BLOCKED with Cloudflare", st, det)
	}
	if st, det := ParseResponse(500, "https://fragment.com/username/testu", availHTML, "testu", false); st != model.StatusError || !strings.Contains(det, "500") {
		t.Fatalf("500 -> (%v, %q), want ERROR", st, det)
	}

	markers := []string{
		`<div id="cf-browser-verification">checking</div>`,
		`<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>`,
		`<title>Just a moment...</title>`,
		`<title>Attention Required! | Cloudflare</title>`,
		`<div class="cf-turnstile"></div>`,
	}
	for _, m := range markers {
		body := availHTML + m
		st, det := ParseResponse(200, "https://fragment.com/username/testu", body, "testu", true)
		if st != model.StatusBlocked || det != "Cloudflare challenge" {
			t.Fatalf("CF marker %q -> (%v, %q), want (BLOCKED, Cloudflare challenge)", m, st, det)
		}
	}
}

func TestParseResponse_Live2026Patterns(t *testing.T) {
	tests := []struct {
		name       string
		finalURL   string
		username   string
		isFourChar bool
		body       string
		wantStatus model.Status
		wantSub    string
	}{
		{
			name:       "durov taken",
			finalURL:   "https://fragment.com/username/durov",
			username:   "durov",
			body:       `<span class="tm-section-header-status tm-status-taken">Taken</span><table><tr data-username="@other"><td class="tm-status-avail">On auction</td></tr></table>`,
			wantStatus: model.StatusTaken,
			wantSub:    "Занят в Telegram (Fragment: Taken)",
		},
		{
			name:       "crypto sold",
			finalURL:   "https://fragment.com/username/crypto",
			username:   "crypto",
			body:       `<span class="tm-section-header-status tm-status-unavail">Sold</span>`,
			wantStatus: model.StatusSold,
			wantSub:    "Продан на Fragment (Sold)",
		},
		{
			name:       "abcd banned and sold",
			finalURL:   "https://fragment.com/username/abcd",
			username:   "abcd",
			isFourChar: true,
			body:       `<span class="tm-section-header-status tm-status-banned">BANNED</span><span class="tm-section-header-status tm-status-unavail">Sold</span>`,
			wantStatus: model.StatusSold,
			wantSub:    "Продан и заблокирован на Fragment (Sold / BANNED)",
		},
		{
			name:       "taya on auction",
			finalURL:   "https://fragment.com/username/taya",
			username:   "taya",
			isFourChar: true,
			body:       `<span class="tm-section-header-status tm-status-avail">On auction</span>`,
			wantStatus: model.StatusAuction,
			wantSub:    "Идёт аукцион Fragment (On auction)",
		},
		{
			name:       "xzqw available with 4char note",
			finalURL:   "https://fragment.com/username/xzqw",
			username:   "xzqw",
			isFourChar: true,
			body:       `<span class="tm-section-header-status tm-status-avail">Available</span>`,
			wantStatus: model.StatusAuction,
			wantSub:    "Аукцион Fragment (Available) | Только аукцион/покупка на Fragment",
		},
		{
			name:       "for sale maps to auction",
			finalURL:   "https://fragment.com/username/forexample",
			username:   "forexample",
			body:       `<span class="tm-section-header-status tm-status-avail">For sale</span>`,
			wantStatus: model.StatusAuction,
			wantSub:    "Продаётся на Fragment (For sale)",
		},
		{
			name:       "standalone banned maps to blocked",
			finalURL:   "https://fragment.com/username/badname",
			username:   "badname",
			body:       `<span class="tm-section-header-status tm-status-banned">BANNED</span>`,
			wantStatus: model.StatusBlocked,
			wantSub:    "Заблокирован на Fragment (BANNED)",
		},
		{
			name:       "header class reversed order",
			finalURL:   "https://fragment.com/username/revorder",
			username:   "revorder",
			body:       `<div class="tm-status-taken tm-section-header-status">Taken</div>`,
			wantStatus: model.StatusTaken,
			wantSub:    "Занят в Telegram (Fragment: Taken)",
		},
		{
			name:       "query redirect isolates exact row",
			finalURL:   "https://fragment.com/?query=zqxwvk94821m",
			username:   "zqxwvk94821m",
			body: `<table>
				<tr class="tm-row-selectable" data-username="@zqxwvk94821x"><td class="tm-status-avail">On auction</td></tr>
				<tr class="tm-row-selectable js-auction-unavail" data-username="@zqxwvk94821m"><td class="tm-status-unavail">Unavailable</td></tr>
				<tr class="tm-row-selectable" data-username="@zqxwvk94821ma"><td class="tm-status-taken">Taken</td></tr>
			</table>`,
			wantStatus: model.StatusAvailable,
			wantSub:    "Fragment: не выставлен (Unavailable)",
		},
		{
			name:       "query redirect without exact row returns unknown instead of neighbor",
			finalURL:   "https://fragment.com/?query=missingname",
			username:   "missingname",
			body: `<table>
				<tr class="tm-row-selectable" data-username="@missingname2"><td class="tm-status-avail">On auction</td></tr>
				<tr class="tm-row-selectable" data-username="@other"><td class="tm-status-taken">Taken</td></tr>
			</table>`,
			wantStatus: model.StatusUnknown,
			wantSub:    "no exact row",
		},
		{
			name:       "4char available appends fragment-only note",
			finalURL:   "https://fragment.com/?query=zqxw",
			username:   "zqxw",
			isFourChar: true,
			body:       `<table><tr data-username="@zqxw"><td class="tm-status-unavail">Unavailable</td></tr></table>`,
			wantStatus: model.StatusAvailable,
			wantSub:    "Fragment: не выставлен (Unavailable) | Только аукцион/покупка на Fragment",
		},
		{
			name:       "footer banned row does not taint header sold",
			finalURL:   "https://fragment.com/username/cleansold",
			username:   "cleansold",
			body:       `<span class="tm-section-header-status tm-status-unavail">Sold</span><table><tr data-username="@bannedother"><td class="tm-status-banned">BANNED</td></tr></table>`,
			wantStatus: model.StatusSold,
			wantSub:    "Продан на Fragment (Sold)",
		},
		{
			name:       "empty chrome shell on query URL maps to rate limited",
			finalURL:   "https://fragment.com/?query=axequ",
			username:   "axequ",
			body:       `<html><body><header>Fragment Usernames Numbers Gifts Stars Premium Ads Connect Telegram Connect TON</header></body></html>`,
			wantStatus: model.StatusRateLimited,
			wantSub:    "soft rate-limit",
		},
		{
			name:       "empty chrome shell without Connect TON maps to rate limited",
			finalURL:   "https://fragment.com/username/iyaci",
			username:   "iyaci",
			body:       `<html><body><nav>Fragment Usernames Numbers Gifts Stars</nav></body></html>`,
			wantStatus: model.StatusRateLimited,
			wantSub:    "soft rate-limit",
		},
		{
			name:       "redirect to root path without status maps to rate limited",
			finalURL:   "https://fragment.com/",
			username:   "iqowi",
			body:       `<html><body><main>empty</main></body></html>`,
			wantStatus: model.StatusRateLimited,
			wantSub:    "soft rate-limit",
		},
		{
			name:       "unknown response returns compact snippet",
			finalURL:   "https://fragment.com/username/weirdpage",
			username:   "weirdpage",
			body:       `<html><head><style>.x{color:red}</style></head><body><p>` + strings.Repeat("hello world ", 25) + `</p></body></html>`,
			wantStatus: model.StatusUnknown,
			wantSub:    "hello world",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, det := ParseResponse(200, tc.finalURL, tc.body, tc.username, tc.isFourChar)
			if st != tc.wantStatus {
				t.Fatalf("status = %v, want %v (details=%q)", st, tc.wantStatus, det)
			}
			if tc.wantSub != "" && !strings.Contains(det, tc.wantSub) {
				t.Fatalf("details = %q, want substring %q", det, tc.wantSub)
			}
			if tc.name == "footer banned row does not taint header sold" && strings.Contains(det, "BANNED") {
				t.Fatalf("unexpected BANNED in details: %q", det)
			}
			if tc.name == "unknown response returns compact snippet" && len([]rune(det)) > 130 {
				t.Fatalf("snippet too long (%d runes): %q", len([]rune(det)), det)
			}
		})
	}
}

func TestIsFragmentBannedDetails(t *testing.T) {
	cases := []struct {
		details string
		want    bool
	}{
		{"Заблокирован на Fragment (BANNED)", true},
		{"Продан и заблокирован на Fragment (Sold / BANNED)", true},
		{"BANNED on Fragment", true},
		{"Занят в Telegram (Fragment: Taken)", false},
		{"Продан на Fragment (Sold)", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsFragmentBannedDetails(tc.details); got != tc.want {
			t.Fatalf("IsFragmentBannedDetails(%q) = %v, want %v", tc.details, got, tc.want)
		}
	}
}

func TestParseResponseHrefFallbackAndDataLater(t *testing.T) {
	// Query redirect without data-username="@{u}" must isolate the exact href="/username/{u}" row
	// without matching prefix-similar rows (/username/foobar or /username/foo/bar).
	queryHTML := `<table>
		<tr class="tm-row-selectable"><td><a href="/username/foobar">foobar</a></td><td class="tm-status-avail">On auction</td></tr>
		<tr class="tm-row-selectable"><td><a href="/username/foo/bar">foo/bar</a></td><td class="tm-status-taken">Taken</td></tr>
		<tr class="tm-row-selectable"><td><a href="/username/foo">foo</a></td><td class="tm-status-unavail">Sold</td></tr>
	</table>`
	st, det := ParseResponse(200, "https://fragment.com/?query=foo", queryHTML, "foo", false)
	if st != model.StatusSold || !strings.Contains(det, "Sold") {
		t.Fatalf("href fallback foo -> (%s, %q), want SOLD", st, det)
	}

	// Non-existent exact match when only prefix exists must fail closed as UNKNOWN.
	st2, _ := ParseResponse(200, "https://fragment.com/?query=foob", queryHTML, "foob", false)
	if st2 != model.StatusUnknown {
		t.Fatalf("href prefix foob must fail closed as UNKNOWN, got %s", st2)
	}

	// Row-scoped data-later="1" annotates Coming soon; data-later="0" / "false" or other-row data-later="1" does not.
	laterHTML := `<table>
		<tr data-username="@later1" data-later="1"><td class="tm-status-unavail">Unavailable</td></tr>
		<tr data-username="@notlater0" data-later="0"><td class="tm-status-unavail">Unavailable</td></tr>
		<tr data-username="@notlaterf" data-later="false"><td class="tm-status-unavail">Unavailable</td></tr>
	</table>`
	stL, detL := ParseResponse(200, "https://fragment.com/?query=later1", laterHTML, "later1", false)
	if stL != model.StatusAvailable || !strings.Contains(detL, "Coming soon") {
		t.Fatalf("later1 -> (%s, %q), want AVAILABLE with Coming soon", stL, detL)
	}
	for _, u := range []string{"notlater0", "notlaterf"} {
		stN, detN := ParseResponse(200, "https://fragment.com/?query="+u, laterHTML, u, false)
		if stN != model.StatusAvailable || strings.Contains(detN, "Coming soon") {
			t.Fatalf("%s -> (%s, %q), want AVAILABLE without Coming soon", u, stN, detN)
		}
	}
}
