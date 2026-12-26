# AGENTS.md

Go backend (`modernc.org/sqlite`, zero CGo) with an embedded Russian single-page GUI (`//go:embed static/index.html`, zero Node/CDN) for checking Telegram usernames on `fragment.com`.

## Ownership Map

| Path | Role |
| --- | --- |
| `go.mod`, `go.sum`, `internal/model/types.go`, `.gitignore`, `.devcontainer/devcontainer.json`, `README.md`, `AGENTS.md` | Module, canonical JSON/domain types, devcontainer, docs |
| `internal/validator/` | Telegram username rules (5-32 free, optional 4-char Fragment-only), input cleanup and dedup |
| `internal/fragment/` | Fragment.com 2026 HTML parser (`href="/username/{u}"` fallback, `data-later="1"` -> `AUCTION`, soft-block detection, `IsFragmentBannedDetails`), `reserved.go` (Telegram system/reserved handle & `core.telegram.org/api/links` route guard, `IsFragmentOracleBlockedDetails`, `IsNonRetryableBlockedDetails`), `t.me` / `t.me/s/` verifiers, `nft.go` (`nft.fragment.com`), `peer.go` (shared anonymous CSRF `doFragmentAPI` + Stage 5 `searchStarsRecipient`), `oracle.go` (Stage 6 `getOwnersHistory` + Stage 7 `initOfferRequest`), SOCKS4/4a dialer, strict-TLS HTTP client |
| `internal/generator/` | Procedural username generator (`cv`, `vc`, `mixed`) with `skipFn` |
| `internal/proxies/` | Multi-format proxy parser (masked display, SSRF/loopback rejection), `sources.go` (curated tiered anonymous/elite proxy feeds, concurrent fetch, priority interleaving), and adaptive target-alive pool manager |
| `internal/storage/` | Pure-Go SQLite store (WAL, `MaxOpenConns(1)`, `ClearAll`) and atomic TXT/CSV/JSON exporter |
| `internal/scanner/` | Engine state machine (`idle`, `running`, `paused`, `stopping`), dynamic retry queue, `Rescan`, `ClearHistory` |
| `internal/server/` | Embedded SPA, HTTP API, non-blocking SSE hub |
| `internal/server/static/index.html` | Single-file Russian GUI (vanilla JS, DOM nodes built with `document.createElement` and `textContent`) |
| `cmd/server/main.go` | Entry point (`HOST`, `PORT`, `DATA_DIR`, `EXPORT_DIR`) and graceful shutdown |

## Architecture Invariants

- **Canonical types.** Keep shared statuses, proxy modes, scan configs, and JSON tags in `internal/model/types.go`.
- **No import cycles.** `internal/proxies` accepts `ClientFactory func(*model.ProxyEntry, time.Duration) (*http.Client, error)` instead of importing `internal/fragment`.
- **Deadlock and race safety.**
  - Keep scanner retries in an unbounded mutex-protected slice queue (`jobQueue` with delayed `readyAt` and a wake broadcast channel). Never push retries synchronously into a bounded worker channel.
  - Guard `HealthCheckWithTarget` (and `HealthCheckTargets`/`HealthCheck`, which delegate to it) with `m.checking` under `m.mu` (reset via `defer`) so overlapping calls return current stats instead of spawning duplicate pools. Default targets are `https://fragment.com` and `https://t.me`, probing sequentially over one reused proxied `*http.Client` and checking expected domain keywords (`fragment` / `telegram`) on real hosts to reject captive portals. Early cancellation on reaching `targetAlive` must never overwrite canceled in-flight probes as dead or checked.
  - Select on `ctx.Done()` in pause gates and retry waits so `Stop()` while paused exits cleanly.
  - Call hooks (`OnResult`, `OnStats`, `OnProxyStats`, `OnCleared`, `onProgress`), SQLite I/O, and HTTP requests outside mutexes.
  - Keep lock ordering strict: `opMu` before `mu` (`ClearHistory` holds `opMu.Lock()` and checks `e.state != ScanStateIdle` / `e.clearing`; `Rescan` holds `opMu.RLock()`).
  - Give SSE subscribers buffered channels (256 slots) and drop events for slow readers so the engine keeps running.
  - Open SQLite with WAL mode, `busy_timeout=5000`, `synchronous=NORMAL`, and `MaxOpenConns(1)` / `MaxIdleConns(1)`.
- **Export consistency.** `Rescan` updates SQLite, decrements the old and increments the new in-memory session status count, and rewrites `available.txt`, `results.csv`, and `results.json`.

## HTTP and SSE API Contract

- `GET /`: embedded `index.html` (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`)
- `GET /api/health`: `{status, version, codespaces, scanning, state}`
- `GET /api/events`: SSE stream sending initial `snapshot`, then `result`, `stats`, `proxy_stats`, `cleared`, `log`
- `POST /api/generate`: `{min_len, max_len, count, style, prefix, suffix, alphabet, include_digits, include_underscore, include_4char, skip_checked}` -> `{usernames, generated, skipped_checked}`
- `POST /api/scan/start`: `{usernames_text, concurrency, jitter_min_ms, jitter_max_ms, include_4char, skip_checked, max_retries, proxy_mode}` -> `{started, queued, skipped_checked, invalid_count}`
- `POST /api/scan/pause`, `POST /api/scan/resume`, `POST /api/scan/stop`, `GET /api/scan/status`
- `POST /api/rescan`: `{username, include_4char}` -> `CheckResult`
- `GET /api/results?status=&q=&limit=500&offset=0`: `{items, total, stats}`
- `POST /api/results/clear`: clears SQLite, resets session stats and exports, emits SSE `cleared` -> `{cleared, deleted, stats}` (returns `409 Conflict` while a scan is active)
- `POST /api/proxies/load`: JSON `{text, default_scheme}` or `multipart/form-data` (`file`, `default_scheme`) -> `{parsed, rejected, duplicates, proxy_stats}`
- `POST /api/proxies/fetch`: `{health_check, limit, target_alive, timeout_ms}` -> `{fetched, proxy_stats}`
- `POST /api/proxies/check`: `{limit, target_alive, timeout_ms}` -> `{proxy_stats}`
- `POST /api/proxies/mode`: `{mode}` -> `{proxy_stats}`
- `GET /api/proxies/status`: `ProxyStats`
- `GET /api/export/available.txt`, `GET /api/export/results.csv`, `GET /api/export/results.json`

## Fragment.com 2026 HTML Parsing Rules

1. Evaluate HTTP status before HTML parsing: `429` -> `RATE_LIMITED`, `403`/`503` -> `BLOCKED`, other non-200 -> `ERROR`.
2. Evaluate Cloudflare markers case-insensitively before Fragment HTML parsing (`cf-browser-verification`, `challenge-platform`, `just a moment...`, `attention required! | cloudflare`, `cf-turnstile`) -> `BLOCKED` (`Cloudflare challenge`).
3. On `/?query=` redirects (or whenever an exact `data-username="@{username}"` row exists), isolate only that `<tr>...</tr>` row (with an exact row-scoped `href="/username/{username}["'?#]` fallback when `data-username` is omitted) so neighboring search results never trigger false `AUCTION` or `TAKEN`. Map `.js-auction-unavail` rows carrying row-scoped `data-later="1"` directly to `AUCTION` (`Аукцион Fragment (Coming soon)`).
4. Status mapping (all with rich Russian `details`, never bare `Unavailable`):
   - `tm-status-avail` (`Available`, `On auction`, `For sale`) -> `AUCTION`
   - `tm-status-taken` (`Taken`) -> `TAKEN`
   - `tm-status-unavail` (`Sold`) -> `SOLD` (append `BANNED on Fragment` when `tm-status-banned` appears in scope)
   - `tm-status-unavail` (`Unavailable`) -> `AVAILABLE` (or `AUCTION` when row carries `data-later="1"`)
   - Standalone `tm-status-banned` -> `BLOCKED` (`BANNED on Fragment`)
   - Soft-block / empty shell (HTTP 200 with zero `tm-status-*` and zero `data-username=`, and either non-query root `/` or Fragment chrome `connect ton` / `fragment`+`usernames`+`numbers`) -> `RATE_LIMITED` (retried and quarantines proxy after 2 consecutive hits)
   - Unmatched -> `UNKNOWN` with tag-stripped snippet (~120 chars)
5. 7-stage fail-closed deep verification (`CheckUsernameDeepWithPeer`, reusing the exact caller `*http.Client` across all stages; `nil` client returns `StatusError`; `CheckUsernameDeep` delegates with empty `peerBaseURL`, `CheckUsernameWithTme` delegates with empty `nftBaseURL`/`peerBaseURL`):
   - Stage 1 (`fragment.com`): continue only when status is `AVAILABLE`.
   - Stage 2 (`t.me/{username}`, 512 KiB cap): any active profile marker (`tgme_page_title`, `tgme_page_extra`, `tgme_page_photo_image`, `tgme_page_verified`, `tgme_page_additional`, `tgme_page_context_link`, non-generic `og:title`, custom `og:image`, non-generic `og:description`, non-generic `tgme_page_description`) -> `TAKEN`. Strict `EMPTY` requires zero active signals plus `tgme_icon_user`, (`noindex, nofollow` or generic contact description), and Telegram markup. Homepage traps (like `t.me/ton`), captive portals, junk 200 HTML, and errors fail closed (`UNKNOWN`/`RATE_LIMITED`/`BLOCKED`/`ERROR`), never `AVAILABLE`.
   - Stage 3 (`t.me/s/{username}`, shallow `*http.Client` copy with `ErrUseLastResponse`, 512 KiB cap): HTTP 200 with channel markers (`tgme_channel_info`, `tgme_widget_message`, `tgme_page_title`) -> `TAKEN`; 3xx redirecting to same host `/{username}` -> `EMPTY`; unrelated redirect -> `ERROR`; junk 200 -> `UNKNOWN`.
   - Stage 4 (`nft.fragment.com/username/{username}.json`, 64 KiB cap): HTTP 200 matching JSON name/Fragment ref -> `SOLD`; `404` -> `ABSENT` (proceeds to Stage 5); junk/unrelated 200 -> `UNKNOWN`; `429`/`403`/`503`/CF handled fail-closed.
   - Stages 5–7 share `doFragmentAPI` (`peer.go`, shallow `*http.Client` copy with `ErrUseLastResponse`, 64 KiB JSON cap, per-proxy `PeerSession` bootstrapped from `GET /stars/buy` with 512 KiB cap, lock-free HTTP I/O, CAS invalidation + refresh-once on `Bad request`):
     - Stage 5 (`searchStarsRecipient`): `ok:true` + `found` -> `TAKEN` (personal user); HTML-unescaped `error` containing `"assigned to a user"` -> `TAKEN` (channel/bot/group); `"can't gift"` / `"gift telegram stars"` -> `TAKEN` (gift-restricted account); `"No Telegram users found"` -> `EMPTY` (proceeds to Stage 6).
     - Stage 6 (`getOwnersHistory(type=1)`, `oracle.go`, pure read-only, all lengths): `ok:true` -> `SOLD`; `error` containing `"auction invalid"` -> non-retryable `BLOCKED` (`Fragment Oracle (Stage 6: Auction invalid)`); `"auction not found"` -> `EMPTY` (proceeds to Stage 7 for 5+-char, or `finalizeAvailable` with `Проверено 6 этапов` for 4-char).
     - Stage 7 (`initOfferRequest(type=1)`, `oracle.go`, strictly 5+-char survivors only): `req_id != ""` or non-empty `min_fee` -> `TAKEN`; `error` containing `"username invalid"` -> non-retryable `BLOCKED` (`Fragment Oracle (Stage 7: Username invalid)`); HTML-unescaped `error` containing `"can't make an offer for this username"` -> `EMPTY` -> `finalizeAvailable` (`Проверено 7 этапов`, unless intercepted by local `reserved.go` -> non-retryable `BLOCKED`).
     - Any HTTP `429`/`403`/`503`/CF/3xx/malformed/unexpected JSON in Stages 5–7 fails closed (`failClosedStage`) and remains retryable (`403`/`503`/CF never match `IsFragmentOracleBlockedDetails`).
6. `isRetryableStatus` uses `fragment.IsNonRetryableBlockedDetails(res.Details)` (`IsFragmentBannedDetails` || `IsTelegramReservedDetails` || `IsFragmentOracleBlockedDetails`) so standalone BANNED (`(banned)`, `banned on fragment`, `sold / banned`), local Telegram reserved handles (`(reserved)`), and deterministic Stage 6/7 Fragment Oracle rejections (`Fragment Oracle (Stage 6: Auction invalid)` / `(Stage 7: Username invalid)`) are non-retryable and do not quarantine healthy proxies, while HTTP `403`/`503`/CF blocks remain retryable.
7. When `isFourChar` is true and status is `AVAILABLE` or `AUCTION`, append the Fragment-only auction warning to `details`. For 5+-char `AVAILABLE` usernames ending in `bot`, append the `@BotFather` bot-only registration warning.

## Security Invariants

- **TLS, cookies, and Proxy Kill Switch.** Enforce `MinVersion: tls.VersionTLS12` with `InsecureSkipVerify: false`, `Jar: nil`, and forward zero auth tokens (`stel_token`, `stel_ton_token`) anywhere and zero cookies to `fragment.com/username/{u}`, `t.me`, `t.me/s/`, or `nft.fragment.com`. The sole scoped cookie exception is Stages 5–7 (`peer.go` / `oracle.go` via `doFragmentAPI`): an ephemeral, anonymous CSRF `Cookie: stel_ssid=<validated>` bootstrapped from `GET {peerBaseURL}/stars/buy` (cached per proxy in `PeerSession`, never shared across proxies, never logged/leaked) attached strictly to the non-redirecting (`ErrUseLastResponse`) `POST {peerBaseURL}/api?hash={hash}` call. Reuse the exact caller `*http.Client` across all 7 stages (`t.me/s/` and Stages 5–7 `POST` use shallow copies with `ErrUseLastResponse` sharing the same `Transport` and `killSwitchDialer`; `nft.fragment.com` and Stages 5–7 JSON responses cap reads at 64 KiB). Call `defer client.CloseIdleConnections()` after creating per-probe or fetch HTTP clients. In `internal/fragment`, wrap every proxied client (`http`/`https` `Transport.DialContext`, `socks5`/`socks5h` `forward` dialer, `socks4`/`socks4a` `forward` dialer) with `killSwitchDialer` so any dial outside the configured proxy `host:port` fails with `proxy kill-switch: blocked non-proxy dial`, and keep DNS resolution remote (HTTP `CONNECT`, SOCKS4a `0.0.0.1`, SOCKS5 `ATYP 0x03`). In `internal/scanner`, refuse direct fallback whenever `proxyMgr.Mode() != direct`: if `Next() == nil`, return a non-retryable `StatusError`, halt active scans via `markKillSwitch()`, and refuse `Rescan`. Reflect active/inactive state in `#killSwitchBadge` in `index.html`.
- **Proxy credentials.** Keep `Raw`, `Username`, and `Password` tagged `json:"-"` on `ProxyEntry`. Expose only masked `Display` (`scheme://***@host:port` or `scheme://host:port`) in `ProxyPublic`, logs, SSE, errors, and exports.
- **SSRF and local rejection.** Reject `localhost`, `localhost.`, loopback (`127.*`, `::1`, `::ffff:127.0.0.1`), unspecified (`0.0.0.0`, `::`), link-local unicast, multicast, and all-numeric/hex/octal IPv4 host encodings (`0x7f000001`, `0x7f.0.0.1`, `0177.0.0.1`, `2130706433`).
- **Web and exports.** Build dynamic DOM in `index.html` exclusively with `document.createElement` and `textContent`. Cap JSON and multipart request bodies to 10 MB with `http.MaxBytesReader`. Escape SQL `LIKE` wildcards (`\`, `%`, `_`). Neutralize CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) on all CSV string fields, including invalid `@`-prefixed usernames.

## Verification Commands

`-race` requires CGo and `gcc` (available on Linux, macOS, and GitHub Codespaces). On Windows without `gcc`, run `go test -count=1 ./...`.

```bash
# Linux / macOS / Codespaces
go vet ./...
go test -race -count=1 ./...
```

```powershell
# Windows PowerShell 5.1 without gcc
go vet ./...; go test -count=1 ./...

# Build binary
go build -o bin/tg-checker.exe ./cmd/server
```

Smoke test against an ephemeral port in PowerShell:

```powershell
$env:PORT='18089'; $env:DATA_DIR='tmp_smoke_data'; $env:EXPORT_DIR='tmp_smoke_exports'
$p = Start-Process -FilePath .\bin\tg-checker.exe -PassThru -NoNewWindow
Invoke-RestMethod http://127.0.0.1:18089/api/health
Stop-Process -Id $p.Id -Force
Remove-Item -Recurse -Force tmp_smoke_data, tmp_smoke_exports
```
