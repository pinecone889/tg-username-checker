package fragment

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txsqlgit/tg-username-checker/internal/model"
)

func TestParseTmeResponse(t *testing.T) {
	tests := []struct {
		name       string
		httpStatus int
		username   string
		body       string
		wantStatus string
		wantSub    string
	}{
		{
			name:       "429 rate limited",
			httpStatus: 429,
			username:   "ibiza",
			body:       `<div class="tgme_page_title">Ibiza</div>`,
			wantStatus: "RATE_LIMITED",
			wantSub:    "429",
		},
		{
			name:       "403 blocked",
			httpStatus: 403,
			username:   "ibiza",
			body:       `forbidden`,
			wantStatus: "BLOCKED",
			wantSub:    "403",
		},
		{
			name:       "cloudflare challenge on 200",
			httpStatus: 200,
			username:   "ibiza",
			body:       `<title>Just a moment...</title><div class="cf-turnstile"></div>`,
			wantStatus: "BLOCKED",
			wantSub:    "Cloudflare",
		},
		{
			name:       "other non-200 error",
			httpStatus: 500,
			username:   "ibiza",
			body:       `boom`,
			wantStatus: "ERROR",
			wantSub:    "500",
		},
		{
			name:       "group ibiza taken",
			httpStatus: 200,
			username:   "ibiza",
			body:       `<div class="tgme_page_title"><span dir="auto">Ibiza</span></div><div class="tgme_page_extra">2 members</div>`,
			wantStatus: "TAKEN",
			wantSub:    "Ibiza · 2 members",
		},
		{
			name:       "channel foxtv taken with html entity",
			httpStatus: 200,
			username:   "foxtv",
			body:       `<div class="tgme_page_title"><span dir="auto">FOX &amp; TV</span></div><div class="tgme_page_extra">427 subscribers</div>`,
			wantStatus: "TAKEN",
			wantSub:    "FOX & TV · 427 subscribers",
		},
		{
			name:       "user axequ taken with photo only",
			httpStatus: 200,
			username:   "axequ",
			body:       `<img class="tgme_page_photo_image" src="https://cdn.example/pic.jpg"/>`,
			wantStatus: "TAKEN",
			wantSub:    "@axequ",
		},
		{
			name:       "verified badge only taken",
			httpStatus: 200,
			username:   "verif",
			body:       `<i class="tgme_page_verified"></i>`,
			wantStatus: "TAKEN",
			wantSub:    "@verif",
		},
		{
			name:       "tgme_page_additional taken",
			httpStatus: 200,
			username:   "addinfo",
			body:       `<div class="tgme_page_additional">View in Telegram</div>`,
			wantStatus: "TAKEN",
			wantSub:    "View in Telegram",
		},
		{
			name:       "tgme_page_context_link taken",
			httpStatus: 200,
			username:   "ctxlink",
			body:       `<a class="tgme_page_context_link" href="/ctxlink">Preview channel</a>`,
			wantStatus: "TAKEN",
			wantSub:    "Preview channel",
		},
		{
			name:       "non-generic og:title taken (reversed attr order)",
			httpStatus: 200,
			username:   "ogchan",
			body:       `<meta property="og:site_name" content="Telegram"><meta content="OG Channel" property="og:title">`,
			wantStatus: "TAKEN",
			wantSub:    "OG Channel",
		},
		{
			name:       "captive portal with og:title and og:image fails closed as UNKNOWN",
			httpStatus: 200,
			username:   "freeuser",
			body:       `<meta property="og:title" content="Wi-Fi Login"><meta property="og:image" content="https://portal.local/logo.png"><h1>Sign in</h1>`,
			wantStatus: "UNKNOWN",
			wantSub:    "Sign in",
		},
		{
			name:       "custom og:image taken",
			httpStatus: 200,
			username:   "ogimg",
			body:       `<meta property="og:title" content="Telegram: Contact @ogimg"><meta property="og:image" content="https://cdn4.telegram-cdn.org/file/custom.jpg">`,
			wantStatus: "TAKEN",
			wantSub:    "@ogimg",
		},
		{
			name:       "homepage trap t.me/ton fails closed as UNKNOWN",
			httpStatus: 200,
			username:   "ton",
			body:       `<html><head><meta property="og:title" content="Telegram – a new era of messaging"><meta property="og:image" content="https://telegram.org/img/t_logo_2x.png"></head><body><main>Fast. Secure. Powerful.</main></body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "общая страница Telegram",
		},
		{
			name:       "empty template with icon and generic description",
			httpStatus: 200,
			username:   "zqxwvk94821m",
			body: `<meta name="robots" content="noindex, nofollow">
				<meta property="og:title" content="Telegram: Contact @zqxwvk94821m">
				<meta property="og:image" content="https://telegram.org/img/t_logo_2x.png">
				<div class="tgme_page_icon"><i class="tgme_icon_user"></i></div>
				<div class="tgme_page_description">If you have <strong>Telegram</strong>, you can contact <a class="tgme_username_link">@zqxwvk94821m</a> right away.</div>`,
			wantStatus: "EMPTY",
			wantSub:    "профиль не найден",
		},
		{
			name:       "empty template with generic og:description You can contact @u stays EMPTY",
			httpStatus: 200,
			username:   "zqxwvk94821m",
			body: `<meta name="robots" content="noindex, nofollow">
				<meta property="og:title" content="Telegram: Contact @zqxwvk94821m">
				<meta property="og:image" content="https://telegram.org/img/t_logo_2x.png">
				<meta property="og:description" content="You can contact @zqxwvk94821m right away.">
				<div class="tgme_page_icon"><i class="tgme_icon_user"></i></div>
				<div class="tgme_page_description">If you have <strong>Telegram</strong>, you can contact <a class="tgme_username_link">@zqxwvk94821m</a> right away.</div>`,
			wantStatus: "EMPTY",
			wantSub:    "профиль не найден",
		},
		{
			name:       "homepage trap with Fast. Secure. Powerful. og:description stays UNKNOWN",
			httpStatus: 200,
			username:   "ton",
			body:       `<html><head><meta property="og:title" content="Telegram – a new era of messaging"><meta property="og:description" content="Fast. Secure. Powerful."><meta property="og:image" content="https://telegram.org/img/t_logo_2x.png"></head><body>Telegram</body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "общая страница Telegram",
		},
		{
			name:       "profile with non-generic og:description and Telegram markup is TAKEN",
			httpStatus: 200,
			username:   "biouser",
			body:       `<meta property="og:site_name" content="Telegram"><meta property="og:title" content="Telegram: Contact @biouser"><meta property="og:description" content="Founder of Acme Labs">`,
			wantStatus: "TAKEN",
			wantSub:    "Founder of Acme Labs",
		},
		{
			name:       "captive portal with non-generic og:description without Telegram markup stays UNKNOWN",
			httpStatus: 200,
			username:   "freeuser",
			body:       `<meta property="og:description" content="Please log in to airport Wi-Fi"><h1>Login</h1>`,
			wantStatus: "UNKNOWN",
			wantSub:    "Login",
		},
		{
			name:       "captive portal 200 HTML fails closed as UNKNOWN",
			httpStatus: 200,
			username:   "zqxwvk94821m",
			body:       `<html><body><h1>Wi-Fi Login Portal</h1><p>Please sign in</p></body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "Wi-Fi Login",
		},
		{
			name:       "title containing script tag stripped safely",
			httpStatus: 200,
			username:   "evilname",
			body:       `<div class="tgme_page_title"><script>alert(1)</script>Real Title</div><div class="tgme_page_extra">1 member</div>`,
			wantStatus: "TAKEN",
			wantSub:    "Real Title · 1 member",
		},
		{
			name:       "unrecognized 200 returns unknown",
			httpStatus: 200,
			username:   "weirdname",
			body:       `<html><body>something unexpected</body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "something unexpected",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotStatus, gotSummary := ParseTmeResponse(tc.httpStatus, tc.body, tc.username)
			if gotStatus != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", gotStatus, tc.wantStatus, gotSummary)
			}
			if tc.wantSub != "" && !strings.Contains(gotSummary, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", gotSummary, tc.wantSub)
			}
			if strings.Contains(strings.ToLower(gotSummary), "<script") || strings.Contains(gotSummary, "alert(1)") {
				t.Fatalf("script content leaked into summary: %q", gotSummary)
			}
		})
	}
}

func TestParseTmeChannelResponse(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		location   string
		body       string
		baseURL    string
		username   string
		wantStatus string
		wantSub    string
	}{
		{name: "200 public channel", status: 200, body: `<div class="tgme_channel_info"></div>`, baseURL: "https://t.me", username: "durov", wantStatus: "TAKEN", wantSub: "публичный канал"},
		{name: "200 widget message", status: 200, body: `<div class="tgme_widget_message">hi</div>`, baseURL: "https://t.me", username: "newschan", wantStatus: "TAKEN"},
		{name: "200 cloudflare", status: 200, body: `<title>Just a moment...</title>`, baseURL: "https://t.me", username: "durov", wantStatus: "BLOCKED"},
		{name: "200 captive portal junk", status: 200, body: `<html><body>Wi-Fi Login</body></html>`, baseURL: "https://t.me", username: "free", wantStatus: "UNKNOWN"},
		{name: "302 relative valid", status: 302, location: "/free", baseURL: "https://t.me", username: "free", wantStatus: "EMPTY", wantSub: "нет публичного канала"},
		{name: "302 absolute valid with query", status: 302, location: "https://t.me/FREE?ref=1#top", baseURL: "https://t.me", username: "free", wantStatus: "EMPTY"},
		{name: "302 scheme downgrade rejected", status: 302, location: "http://t.me/free", baseURL: "https://t.me", username: "free", wantStatus: "ERROR", wantSub: "подозрительный редирект"},
		{name: "302 hijack foreign host", status: 302, location: "https://captive.example/free", baseURL: "https://t.me", username: "free", wantStatus: "ERROR", wantSub: "подозрительный редирект"},
		{name: "302 hijack wrong path", status: 302, location: "/login", baseURL: "https://t.me", username: "free", wantStatus: "ERROR", wantSub: "подозрительный редирект"},
		{name: "302 missing location", status: 302, location: "", baseURL: "https://t.me", username: "free", wantStatus: "ERROR"},
		{name: "429 rate limited", status: 429, baseURL: "https://t.me", username: "free", wantStatus: "RATE_LIMITED"},
		{name: "403 blocked", status: 403, baseURL: "https://t.me", username: "free", wantStatus: "BLOCKED"},
		{name: "500 error", status: 500, baseURL: "https://t.me", username: "free", wantStatus: "ERROR"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := ParseTmeChannelResponse(tc.status, tc.location, tc.body, tc.baseURL, tc.username)
			if got != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", got, tc.wantStatus, sum)
			}
			if tc.wantSub != "" && !strings.Contains(sum, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", sum, tc.wantSub)
			}
		})
	}
}

func TestCheckUsernameDeep_FourStagesFailClosedOverProxy(t *testing.T) {
	var fragProxy, tmeProxy, chanProxy, nftProxy, directHits atomic.Int64

	count := func(r *http.Request, proxyCtr *atomic.Int64) {
		if r.Header.Get("X-Via-Mock-Proxy") == "yes" {
			proxyCtr.Add(1)
		} else {
			directHits.Add(1)
		}
	}

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r, &fragProxy)
		switch r.URL.Path {
		case "/username/durov":
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-taken">Taken</span>`))
		default:
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-unavail">Unavailable</span>`))
		}
	}))
	defer fragSrv.Close()

	tmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s/") {
			count(r, &chanProxy)
			u := strings.TrimPrefix(r.URL.Path, "/s/")
			switch u {
			case "chanonly":
				_, _ = w.Write([]byte(`<div class="tgme_channel_info">Public Channel</div>`))
			case "hijack":
				http.Redirect(w, r, "https://captive.example/login", http.StatusFound)
			default:
				http.Redirect(w, r, "/"+u, http.StatusFound)
			}
			return
		}
		count(r, &tmeProxy)
		switch r.URL.Path {
		case "/ibiza":
			_, _ = w.Write([]byte(`<div class="tgme_page_title">Ibiza</div><div class="tgme_page_extra">2 members</div>`))
		case "/tme429":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/tmeportal":
			_, _ = w.Write([]byte(`<html><body>WiFi Login</body></html>`))
		default:
			u := strings.TrimPrefix(r.URL.Path, "/")
			_, _ = w.Write([]byte(`<meta name="robots" content="noindex, nofollow"><div class="tgme_page_icon"><i class="tgme_icon_user"></i></div><div class="tgme_page_description">If you have Telegram, you can contact @` + u + ` right away.</div>`))
		}
	}))
	defer tmeSrv.Close()

	nftSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count(r, &nftProxy)
		switch r.URL.Path {
		case "/username/mintednft.json":
			_, _ = w.Write([]byte(`{"name":"@mintednft","description":"Telegram username","image":"https://nft.fragment.com/username/mintednft.webp"}`))
		case "/username/nftjunk.json":
			_, _ = w.Write([]byte(`<html><body>bad gateway html</body></html>`))
		case "/username/nft429.json":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nftSrv.Close()

	fwdClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Set("X-Via-Mock-Proxy", "yes")
		resp, err := fwdClient.Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer mockProxy.Close()

	ph, pp := splitHostPortMust(t, mockProxy.Listener.Addr().String())
	client, err := NewHTTPClient(&model.ProxyEntry{Scheme: "http", Host: ph, Port: pp}, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	defer client.CloseIdleConnections()

	// Nil client must fail closed without dialing.
	if nilRes := CheckUsernameDeep(context.Background(), nil, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "free", false); nilRes.Status != model.StatusError {
		t.Fatalf("nil client -> %+v, want ERROR", nilRes)
	}

	// 1. Fragment TAKEN stops at Stage 1.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "durov", false); r.Status != model.StatusTaken {
		t.Fatalf("durov -> %+v", r)
	}
	// 2. Stage 2 TAKEN flips Unavailable -> TAKEN.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "ibiza", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "Ibiza · 2 members") {
		t.Fatalf("ibiza -> %+v", r)
	}
	// 3. Stage 2 429 fails closed as RATE_LIMITED (NEVER AVAILABLE!).
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "tme429", false); r.Status != model.StatusRateLimited || !strings.Contains(r.Details, "Stage 2") {
		t.Fatalf("tme429 -> %+v", r)
	}
	// 4. Stage 2 captive portal fails closed as UNKNOWN.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "tmeportal", false); r.Status != model.StatusUnknown || !strings.Contains(r.Details, "Stage 2") {
		t.Fatalf("tmeportal -> %+v", r)
	}
	// 5. Stage 3 public channel preview TAKEN.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "chanonly", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "t.me/s/") {
		t.Fatalf("chanonly -> %+v", r)
	}
	// 6. Stage 3 redirect hijack fails closed as ERROR.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "hijack", false); r.Status != model.StatusError || !strings.Contains(r.Details, "Stage 3") {
		t.Fatalf("hijack -> %+v", r)
	}
	// 7. Stage 4 minted TON NFT flips to SOLD.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "mintednft", false); r.Status != model.StatusSold || !strings.Contains(r.Details, "nft.fragment.com") {
		t.Fatalf("mintednft -> %+v", r)
	}
	// 8. Stage 4 junk 200 HTML fails closed as UNKNOWN.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "nftjunk", false); r.Status != model.StatusUnknown || !strings.Contains(r.Details, "Stage 4") {
		t.Fatalf("nftjunk -> %+v", r)
	}
	// 9. Stage 4 429 fails closed as RATE_LIMITED.
	if r := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "nft429", false); r.Status != model.StatusRateLimited || !strings.Contains(r.Details, "Stage 4") {
		t.Fatalf("nft429 -> %+v", r)
	}
	// 10. All 4 stages pass -> AVAILABLE with 4-stage Russian note + HTTPStatus preserved as 200.
	rFree := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, "zqxwvk94821m", false)
	if rFree.Status != model.StatusAvailable || rFree.HTTPStatus != 200 || !strings.Contains(rFree.Details, "Проверено 4 этапа") {
		t.Fatalf("zqxwvk94821m -> %+v", rFree)
	}
	// 11. 3-stage CheckUsernameWithTme (NFT disabled) preserves fail-closed & 3-stage wording + 4-char note.
	r3 := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "zqxw", true)
	if r3.Status != model.StatusAvailable || !strings.Contains(r3.Details, "Проверено 3 этапа") || !strings.Contains(r3.Details, "Только аукцион/покупка на Fragment") {
		t.Fatalf("3-stage zqxw -> %+v", r3)
	}
	if r3Err := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "tme429", false); r3Err.Status != model.StatusRateLimited {
		t.Fatalf("3-stage tme429 must fail closed, got %+v", r3Err)
	}

	// 12. Reserved Telegram system handles (e.g. admin, support, settings) fail closed as BLOCKED (not AVAILABLE).
	for _, reserved := range []string{"admin", "support", "settings"} {
		rRes := CheckUsernameDeep(context.Background(), client, fragSrv.URL, tmeSrv.URL, nftSrv.URL, reserved, false)
		if rRes.Status != model.StatusBlocked || !IsNonRetryableBlockedDetails(rRes.Details) || !IsTelegramReservedDetails(rRes.Details) {
			t.Fatalf("reserved %q -> %+v, want non-retryable BLOCKED (reserved)", reserved, rRes)
		}
	}
	// 13. 1-stage CheckUsernameDeep (tmeBaseURL == "" && nftBaseURL == "") also enforces reserved guard.
	r1Reserved := CheckUsernameDeep(context.Background(), client, fragSrv.URL, "", "", "admin", false)
	if r1Reserved.Status != model.StatusBlocked || !IsTelegramReservedDetails(r1Reserved.Details) {
		t.Fatalf("1-stage reserved admin -> %+v, want BLOCKED (reserved)", r1Reserved)
	}

	if directHits.Load() != 0 {
		t.Fatalf("LEAK: directHits = %d, want 0", directHits.Load())
	}
	if fragProxy.Load() != 16 || tmeProxy.Load() != 14 || chanProxy.Load() != 10 || nftProxy.Load() != 7 {
		t.Fatalf("unexpected proxied hit counts: frag=%d tme=%d chan=%d nft=%d", fragProxy.Load(), tmeProxy.Load(), chanProxy.Load(), nftProxy.Load())
	}
}

func TestReservedTelegramHelpers(t *testing.T) {
	for _, u := range []string{"admin", "@SUPPORT", "settings", "security", "telegram"} {
		if !IsReservedTelegramUsername(u) {
			t.Errorf("expected %q to be reserved", u)
		}
	}
	for _, u := range []string{"zqxwvk94821m", "free", "test", "user", "news", ""} {
		if IsReservedTelegramUsername(u) {
			t.Errorf("expected %q NOT to be reserved", u)
		}
	}
	if !IsNonRetryableBlockedDetails("Заблокирован на Fragment (BANNED)") {
		t.Error("expected Fragment BANNED to be non-retryable")
	}
	if !IsNonRetryableBlockedDetails(reservedTelegramDetails) {
		t.Error("expected Telegram reserved details to be non-retryable")
	}
	if IsNonRetryableBlockedDetails("HTTP 403 (Cloudflare challenge)") {
		t.Error("expected Cloudflare 403 to remain retryable")
	}
}
