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

	"github.com/pinecone889/tg-username-checker/internal/model"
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
			name:       "empty template with generic description and icon",
			httpStatus: 200,
			username:   "zqxwvk94821m",
			body: `<meta name="robots" content="noindex, nofollow">
				<div class="tgme_page_icon"><i class="tgme_icon_user"></i></div>
				<div class="tgme_page_description">If you have <strong>Telegram</strong>, you can contact <a class="tgme_username_link">@zqxwvk94821m</a> right away.</div>`,
			wantStatus: "EMPTY",
			wantSub:    "профиль не найден",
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

func TestTwoStageFragmentAndTmeOverProxy_ZeroDirectHits(t *testing.T) {
	var fragProxyHits, fragDirectHits atomic.Int64
	var tmeProxyHits, tmeDirectHits atomic.Int64

	fragSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") == "yes" {
			fragProxyHits.Add(1)
		} else {
			fragDirectHits.Add(1)
		}
		switch r.URL.Path {
		case "/username/ibiza", "/username/zqxwvk94821m", "/username/errcheck":
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-unavail">Unavailable</span>`))
		case "/username/durov":
			_, _ = w.Write([]byte(`<span class="tm-section-header-status tm-status-taken">Taken</span>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fragSrv.Close()

	tmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Via-Mock-Proxy") == "yes" {
			tmeProxyHits.Add(1)
		} else {
			tmeDirectHits.Add(1)
		}
		switch r.URL.Path {
		case "/ibiza":
			_, _ = w.Write([]byte(`<div class="tgme_page_title">Ibiza</div><div class="tgme_page_extra">2 members</div>`))
		case "/zqxwvk94821m":
			_, _ = w.Write([]byte(`<meta name="robots" content="noindex, nofollow"><div class="tgme_page_icon"><i class="tgme_icon_user"></i></div><div class="tgme_page_description">If you have Telegram, you can contact @zqxwvk94821m right away.</div>`))
		case "/errcheck":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tmeSrv.Close()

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

	// 1. Fragment Unavailable + t.me TAKEN -> flips to TAKEN.
	resIbiza := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "ibiza", false)
	if resIbiza.Status != model.StatusTaken || !strings.Contains(resIbiza.Details, "Ibiza · 2 members") || !strings.Contains(resIbiza.Details, "Unavailable") {
		t.Fatalf("ibiza unexpected result: %+v", resIbiza)
	}

	// 2. Fragment Unavailable + t.me EMPTY -> AVAILABLE with rich Russian note.
	resFree := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "zqxwvk94821m", false)
	if resFree.Status != model.StatusAvailable || !strings.Contains(resFree.Details, "профиль не найден") || !strings.Contains(resFree.Details, "скрытый резерв") {
		t.Fatalf("zqxwvk94821m unexpected result: %+v", resFree)
	}

	// 3. Fragment Unavailable + t.me 429 -> stays AVAILABLE with manual-check warning.
	resErr := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "errcheck", true)
	if resErr.Status != model.StatusAvailable || !strings.Contains(resErr.Details, "не удалось проверить") || !strings.Contains(resErr.Details, "Только аукцион/покупка на Fragment") {
		t.Fatalf("errcheck unexpected result: %+v", resErr)
	}

	// 4. Fragment TAKEN -> skips Stage 2 t.me request entirely.
	resDurov := CheckUsernameWithTme(context.Background(), client, fragSrv.URL, tmeSrv.URL, "durov", false)
	if resDurov.Status != model.StatusTaken {
		t.Fatalf("durov unexpected result: %+v", resDurov)
	}

	if fragProxyHits.Load() != 4 || tmeProxyHits.Load() != 3 {
		t.Fatalf("expected fragProxyHits=4, tmeProxyHits=3; got frag=%d tme=%d", fragProxyHits.Load(), tmeProxyHits.Load())
	}
	if fragDirectHits.Load() != 0 || tmeDirectHits.Load() != 0 {
		t.Fatalf("LEAK: fragDirectHits=%d tmeDirectHits=%d", fragDirectHits.Load(), tmeDirectHits.Load())
	}
}
