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

func TestParseFragmentPeerResponse(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		username   string
		body       string
		wantStatus string
		wantSub    string
	}{
		{
			name:       "active personal user found",
			status:     200,
			username:   "alexey",
			body:       `{"ok":true,"found":{"myself":false,"recipient":"abc","name":"<b>Alexey</b>"}}`,
			wantStatus: "TAKEN",
			wantSub:    "Alexey",
		},
		{
			name:       "active personal user empty name falls back to @username",
			status:     200,
			username:   "noname1",
			body:       `{"ok":true,"found":{"myself":false,"recipient":"abc","name":""}}`,
			wantStatus: "TAKEN",
			wantSub:    "@noname1",
		},
		{
			name:       "channel or bot assigned to a user error",
			status:     200,
			username:   "telegram",
			body:       `{"error":"Please enter a username assigned to a user."}`,
			wantStatus: "TAKEN",
			wantSub:    "канал/бот/группа",
		},
		{
			name:       "gift-restricted user html-escaped error maps to TAKEN",
			status:     200,
			username:   "notoscam",
			body:       `{"error":"You can&#39;t gift Telegram Stars to this account at this moment."}`,
			wantStatus: "TAKEN",
			wantSub:    "ограниченными подарками",
		},
		{
			name:       "no telegram users found",
			status:     200,
			username:   "zqxwvk94821m",
			body:       `{"error":"No Telegram users found."}`,
			wantStatus: "EMPTY",
		},
		{
			name:       "bad request triggers session expired",
			status:     200,
			username:   "zqxwvk94821m",
			body:       `{"error":"Bad request"}`,
			wantStatus: "SESSION_EXPIRED",
		},
		{
			name:       "429 rate limited",
			status:     429,
			username:   "free1",
			body:       `too many`,
			wantStatus: "RATE_LIMITED",
		},
		{
			name:       "403 cloudflare blocked",
			status:     403,
			username:   "free1",
			body:       `<div class="cf-turnstile"></div>`,
			wantStatus: "BLOCKED",
			wantSub:    "Cloudflare",
		},
		{
			name:       "200 cloudflare blocked",
			status:     200,
			username:   "free1",
			body:       `<title>Just a moment...</title>`,
			wantStatus: "BLOCKED",
		},
		{
			name:       "302 redirect fails closed as ERROR",
			status:     302,
			username:   "free1",
			body:       ``,
			wantStatus: "ERROR",
			wantSub:    "302",
		},
		{
			name:       "malformed JSON fails closed as UNKNOWN",
			status:     200,
			username:   "free1",
			body:       `<html><body>captive portal</body></html>`,
			wantStatus: "UNKNOWN",
			wantSub:    "captive portal",
		},
		{
			name:       "unexpected JSON payload fails closed as UNKNOWN",
			status:     200,
			username:   "free1",
			body:       `{"ok":false}`,
			wantStatus: "UNKNOWN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, sum := ParseFragmentPeerResponse(tc.status, tc.body, tc.username)
			if got != tc.wantStatus {
				t.Fatalf("status = %q, want %q (summary=%q)", got, tc.wantStatus, sum)
			}
			if tc.wantSub != "" && !strings.Contains(sum, tc.wantSub) {
				t.Fatalf("summary = %q, want substring %q", sum, tc.wantSub)
			}
			if strings.Contains(sum, "<b>") {
				t.Fatalf("HTML leaked into summary: %q", sum)
			}
		})
	}
}

func TestCheckFragmentPeerBootstrapRefreshAndNoRedirectCookieLeak(t *testing.T) {
	var bootstrapCalls atomic.Int32
	var redirectTargetHits atomic.Int32

	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stars/buy" {
			n := bootstrapCalls.Add(1)
			hash := "aaaa1111bbbb2222"
			ssid := "ssid_token_first_123"
			if n >= 2 {
				hash = "cccc3333dddd4444"
				ssid = "ssid_token_second_456"
			}
			http.SetCookie(w, &http.Cookie{Name: "stel_ssid", Value: ssid, Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"apiUrl":"\/api?hash=` + hash + `"}`))
			return
		}
		if r.URL.Path == "/api" {
			_ = r.ParseForm()
			q := r.FormValue("query")
			cookie := r.Header.Get("Cookie")
			hash := r.URL.Query().Get("hash")

			if q == "redirhijack" {
				http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
				return
			}
			if q == "expiredonce" && hash == "aaaa1111bbbb2222" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"error":"Bad request"}`))
				return
			}
			if q == "alwaysbad" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"error":"Bad request"}`))
				return
			}
			if cookie != "stel_ssid=ssid_token_first_123" && cookie != "stel_ssid=ssid_token_second_456" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"error":"Bad request"}`))
				return
			}
			if q == "aliveuser" {
				_, _ = w.Write([]byte(`{"ok":true,"found":{"name":"Alive User","recipient":"xyz"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"error":"No Telegram users found."}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fragSrv.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	sess := &PeerSession{}

	// 1. First call bootstraps session and caches it.
	st, sum, code, err := CheckFragmentPeer(context.Background(), client, sess, fragSrv.URL, "aliveuser")
	if err != nil || st != "TAKEN" || sum != "Alive User" || code != 200 {
		t.Fatalf("aliveuser -> st=%q sum=%q code=%d err=%v", st, sum, code, err)
	}
	// 2. Second call reuses cached session (no extra /stars/buy bootstrap).
	st, _, _, err = CheckFragmentPeer(context.Background(), client, sess, fragSrv.URL, "freehandle1")
	if err != nil || st != "EMPTY" {
		t.Fatalf("freehandle1 -> st=%q err=%v", st, err)
	}
	if bootstrapCalls.Load() != 1 {
		t.Fatalf("expected cached session reused (1 bootstrap), got %d", bootstrapCalls.Load())
	}

	// 3. Bad request triggers refresh-once and succeeds on retry.
	st, _, _, err = CheckFragmentPeer(context.Background(), client, sess, fragSrv.URL, "expiredonce")
	if err != nil || st != "EMPTY" {
		t.Fatalf("expiredonce -> st=%q err=%v", st, err)
	}
	if bootstrapCalls.Load() != 2 {
		t.Fatalf("expected 1 session refresh (2 bootstraps total), got %d", bootstrapCalls.Load())
	}

	// 4. Persistent Bad request fails closed as ERROR (never loops infinitely).
	st, _, _, err = CheckFragmentPeer(context.Background(), client, sess, fragSrv.URL, "alwaysbad")
	if err != nil || st != "ERROR" {
		t.Fatalf("alwaysbad -> st=%q err=%v, want ERROR", st, err)
	}

	// 5. Redirect hijack on POST /api?hash= must NOT be followed (cookie never replayed).
	st, _, code, err = CheckFragmentPeer(context.Background(), client, sess, fragSrv.URL, "redirhijack")
	if err != nil || st != "ERROR" || code != 302 {
		t.Fatalf("redirhijack -> st=%q code=%d err=%v, want ERROR 302", st, code, err)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("COOKIE LEAK: redirect target received %d hits, want 0", redirectTargetHits.Load())
	}
	if client.Jar != nil {
		t.Fatal("client.Jar must remain nil")
	}
}

func TestCheckUsernameDeepWithPeer_SevenStagesAndSuffixes(t *testing.T) {
	var directHits, proxyPeerHits, offerCallsOn4Char atomic.Int64
	var leakedCookies atomic.Int64

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") != "yes" {
			directHits.Add(1)
		}
		switch r.URL.Path {
		case "/stars/buy":
			proxyPeerHits.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "stel_ssid", Value: "anon_csrf_9999", Path: "/"})
			_, _ = w.Write([]byte(`"apiUrl":"\/api?hash=deadbeef12345678"`))
			return
		case "/api":
			proxyPeerHits.Add(1)
			if r.Header.Get("Cookie") != "stel_ssid=anon_csrf_9999" {
				_, _ = w.Write([]byte(`{"error":"Bad request"}`))
				return
			}
			_ = r.ParseForm()
			method := r.FormValue("method")
			switch method {
			case "searchStarsRecipient":
				switch r.FormValue("query") {
				case "silentuser1":
					_, _ = w.Write([]byte(`{"ok":true,"found":{"name":"Silent User","recipient":"r1"}}`))
				case "silentchan1":
					_, _ = w.Write([]byte(`{"error":"Please enter a username assigned to a user."}`))
				case "notoscam1":
					_, _ = w.Write([]byte(`{"error":"You can&#39;t gift Telegram Stars to this account at this moment."}`))
				case "peer429":
					w.WriteHeader(http.StatusTooManyRequests)
				default:
					_, _ = w.Write([]byte(`{"error":"No Telegram users found."}`))
				}
			case "getOwnersHistory":
				switch r.FormValue("username") {
				case "histnft1":
					_, _ = w.Write([]byte(`{"ok":true,"body":"<tr><td>Transferred</td></tr>"}`))
				case "sliceghost":
					_, _ = w.Write([]byte(`{"error":"Auction invalid"}`))
				case "stage6cf":
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`<div class="cf-turnstile"></div>`))
				default:
					_, _ = w.Write([]byte(`{"error":"Auction not found"}`))
				}
			case "initOfferRequest":
				u := r.FormValue("username")
				if len(u) == 4 {
					offerCallsOn4Char.Add(1)
				}
				switch u {
				case "offertaken":
					_, _ = w.Write([]byte(`{"req_id":"req123","min_fee":"1"}`))
				case "cloudghost":
					_, _ = w.Write([]byte(`{"error":"Username invalid"}`))
				case "stage7cf":
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`forbidden`))
				default:
					_, _ = w.Write([]byte(`{"error":"You can&#39;t make an offer for this username at the moment."}`))
				}
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		default:
			if r.Header.Get("Cookie") != "" {
				leakedCookies.Add(1)
			}
			u := strings.TrimPrefix(r.URL.Path, "/username/")
			if u == "latername1" {
				_, _ = w.Write([]byte(`<table><tr data-username="@latername1" data-later="1"><td class="tm-status-unavail">Unavailable</td></tr></table>`))
				return
			}
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-unavail">Unavailable</span>`))
		}
	}))
	defer fragSrv.Close()

	tmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") != "yes" {
			directHits.Add(1)
		}
		if r.Header.Get("Cookie") != "" {
			leakedCookies.Add(1)
		}
		if strings.HasPrefix(r.URL.Path, "/s/") {
			http.Redirect(w, r, "/"+strings.TrimPrefix(r.URL.Path, "/s/"), http.StatusFound)
			return
		}
		u := strings.TrimPrefix(r.URL.Path, "/")
		_, _ = w.Write([]byte(`<meta name="robots" content="noindex, nofollow"><i class="tgme_icon_user"></i>If you have Telegram, you can contact @` + u))
	}))
	defer tmeSrv.Close()

	nftSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") != "yes" {
			directHits.Add(1)
		}
		if r.Header.Get("Cookie") != "" {
			leakedCookies.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer nftSrv.Close()

	fwdClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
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

	sess := &PeerSession{}

	// 1. Stage 5 catches silent user, channel/bot, and gift-restricted user (notoscam1).
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "silentuser1", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "Silent User") {
		t.Fatalf("silentuser1 -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "silentchan1", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "канал/бот/группа") {
		t.Fatalf("silentchan1 -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "notoscam1", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "ограниченными подарками") {
		t.Fatalf("notoscam1 -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "peer429", false); r.Status != model.StatusRateLimited || !strings.Contains(r.Details, "Stage 5") {
		t.Fatalf("peer429 -> %+v", r)
	}

	// 2. Stage 6 catches historical NFT (SOLD), Auction invalid (non-retryable BLOCKED), and CF 403 (retryable BLOCKED).
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "histnft1", false); r.Status != model.StatusSold || !strings.Contains(r.Details, "Stage 6") {
		t.Fatalf("histnft1 -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "sliceghost", false); r.Status != model.StatusBlocked || !IsFragmentOracleBlockedDetails(r.Details) || !IsNonRetryableBlockedDetails(r.Details) {
		t.Fatalf("sliceghost -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "stage6cf", false); r.Status != model.StatusBlocked || IsNonRetryableBlockedDetails(r.Details) {
		t.Fatalf("stage6cf must remain retryable BLOCKED, got %+v", r)
	}

	// 3. Stage 7 catches offer-eligible TAKEN, Username invalid (non-retryable BLOCKED), and 403 (retryable BLOCKED).
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "offertaken", false); r.Status != model.StatusTaken || !strings.Contains(r.Details, "оффер") {
		t.Fatalf("offertaken -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "cloudghost", false); r.Status != model.StatusBlocked || !IsFragmentOracleBlockedDetails(r.Details) || !IsNonRetryableBlockedDetails(r.Details) {
		t.Fatalf("cloudghost -> %+v", r)
	}
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "stage7cf", false); r.Status != model.StatusBlocked || IsNonRetryableBlockedDetails(r.Details) {
		t.Fatalf("stage7cf must remain retryable BLOCKED, got %+v", r)
	}

	// 4. All 7 stages pass -> AVAILABLE with "Проверено 7 этапов".
	if r := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "zqxwvk94821m", false); r.Status != model.StatusAvailable || !strings.Contains(r.Details, "Проверено 7 этапов") {
		t.Fatalf("zqxwvk94821m -> %+v", r)
	}
	// 5. data-later="1" maps directly to AUCTION (Coming soon) at Stage 1.
	rLater := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "latername1", false)
	if rLater.Status != model.StatusAuction || !strings.Contains(rLater.Details, "Coming soon") {
		t.Fatalf("latername1 -> %+v, want AUCTION (Coming soon)", rLater)
	}
	// 6. 5+-char *bot handle gets bot-only registration warning; 4-char skips Stage 7 -> 6 stages + 4-char note.
	rBot := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "mycoolbot", false)
	if rBot.Status != model.StatusAvailable || !strings.Contains(rBot.Details, "Проверено 7 этапов") || !strings.Contains(rBot.Details, "@BotFather") || strings.Count(rBot.Details, botOnlySuffix) != 1 {
		t.Fatalf("mycoolbot -> %+v", rBot)
	}
	rFourBot := CheckUsernameDeepWithPeer(context.Background(), client, sess, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, "abot", true)
	if rFourBot.Status != model.StatusAvailable || !strings.Contains(rFourBot.Details, "Проверено 6 этапов") || strings.Contains(rFourBot.Details, "@BotFather") || !strings.Contains(rFourBot.Details, "Только аукцион") {
		t.Fatalf("4-char abot -> %+v", rFourBot)
	}
	if offerCallsOn4Char.Load() != 0 {
		t.Fatalf("Stage 7 initOfferRequest must NEVER be called for 4-char handles, got %d calls", offerCallsOn4Char.Load())
	}
	// 7. Expanded official reserved routes (including newly added 7) fail closed as BLOCKED (reserved).
	for _, resName := range []string{"addemoji", "addstickers", "boost", "invoice", "joinchat", "proxy", "setlanguage", "socks", "terms", "passport"} {
		rRes := CheckUsernameDeepWithPeer(context.Background(), client, nil, fragSrv.URL, tmeSrv.URL, nftSrv.URL, fragSrv.URL, resName, false)
		if rRes.Status != model.StatusBlocked || !IsTelegramReservedDetails(rRes.Details) {
			t.Fatalf("reserved %q -> %+v", resName, rRes)
		}
	}

	if directHits.Load() != 0 {
		t.Fatalf("LEAK: directHits = %d, want 0", directHits.Load())
	}
	if leakedCookies.Load() != 0 {
		t.Fatalf("COOKIE LEAK: %d non-peer requests received a Cookie header", leakedCookies.Load())
	}
	if proxyPeerHits.Load() == 0 {
		t.Fatal("expected Stage 5-7 peer/oracle requests to route via proxy")
	}
}
