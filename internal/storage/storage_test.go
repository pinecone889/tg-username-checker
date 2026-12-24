package storage

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pinecone889/tg-username-checker/internal/model"
)

func TestOpenCloseAndPersistence(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested", "history.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	orig := model.CheckResult{
		Username:   "Alice_Test",
		Status:     model.StatusAvailable,
		Details:    "Unavailable on Fragment",
		HTTPStatus: 200,
		ProxyUsed:  "socks5://***@1.2.3.4:1080",
		LatencyMS:  123,
		IsFourChar: true,
		CheckedAt:  "2026-05-01T10:00:00Z",
	}
	if err := store.Upsert(ctx, orig, "sess-1"); err != nil {
		t.Fatalf("Upsert failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	got, err := reopened.GetByUsername(ctx, "ALICE_TEST")
	if err != nil {
		t.Fatalf("GetByUsername failed: %v", err)
	}
	if got == nil {
		t.Fatal("expected persisted result, got nil")
	}
	if got.Username != "alice_test" {
		t.Fatalf("expected lowercased username alice_test, got %q", got.Username)
	}
	if got.Status != orig.Status || got.Details != orig.Details || got.HTTPStatus != orig.HTTPStatus ||
		got.ProxyUsed != orig.ProxyUsed || got.LatencyMS != orig.LatencyMS || got.IsFourChar != orig.IsFourChar ||
		got.CheckedAt != orig.CheckedAt {
		t.Fatalf("persisted mismatch: got %+v, want %+v", got, orig)
	}
}

func TestIsCheckedAndFilterUncheckedChunking(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const total = 1205
	candidates := make([]string, 0, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("user_%04d", i)
		candidates = append(candidates, name)
		if i%2 == 0 {
			res := model.CheckResult{
				Username:  name,
				Status:    model.StatusTaken,
				CheckedAt: "2026-05-01T10:00:00Z",
			}
			if err := store.Upsert(ctx, res, "sess-chunk"); err != nil {
				t.Fatalf("Upsert %s failed: %v", name, err)
			}
		}
	}

	checked, err := store.IsChecked(ctx, "USER_0004")
	if err != nil {
		t.Fatalf("IsChecked failed: %v", err)
	}
	if !checked {
		t.Fatal("expected user_0004 to be checked")
	}
	checked, err = store.IsChecked(ctx, "user_0005")
	if err != nil {
		t.Fatalf("IsChecked failed: %v", err)
	}
	if checked {
		t.Fatal("expected user_0005 to be unchecked")
	}

	// Include upper-case variant and empty string to verify normalization.
	input := append([]string{"", "USER_0000"}, candidates...)
	unchecked, skipped, err := store.FilterUnchecked(ctx, input)
	if err != nil {
		t.Fatalf("FilterUnchecked failed: %v", err)
	}

	wantSkipped := (total+1)/2 + 1 // even indices 0..1204 = 603, plus duplicate USER_0000
	wantUnchecked := total / 2     // odd indices 1..1203 = 602
	if skipped != wantSkipped {
		t.Fatalf("skipped=%d, want %d", skipped, wantSkipped)
	}
	if len(unchecked) != wantUnchecked {
		t.Fatalf("len(unchecked)=%d, want %d", len(unchecked), wantUnchecked)
	}
	if unchecked[0] != "user_0001" || unchecked[len(unchecked)-1] != "user_1203" {
		t.Fatalf("unexpected unchecked bounds: first=%q last=%q", unchecked[0], unchecked[len(unchecked)-1])
	}
}

func TestRescanUpsertOverwritesAndSessionCounts(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	first := model.CheckResult{
		Username:   "rescan_me",
		Status:     model.StatusRateLimited,
		Details:    "HTTP 429",
		HTTPStatus: 429,
		ProxyUsed:  "http://1.1.1.1:8080",
		LatencyMS:  500,
		IsFourChar: false,
		CheckedAt:  "2026-05-01T10:00:00Z",
	}
	if err := store.Upsert(ctx, first, "sess-1"); err != nil {
		t.Fatalf("first Upsert failed: %v", err)
	}

	updated := model.CheckResult{
		Username:   "RESCAN_ME",
		Status:     model.StatusAvailable,
		Details:    "Unavailable on Fragment",
		HTTPStatus: 200,
		ProxyUsed:  "direct",
		LatencyMS:  85,
		IsFourChar: true,
		CheckedAt:  "2026-05-01T10:05:00Z",
	}
	if err := store.Upsert(ctx, updated, "sess-2"); err != nil {
		t.Fatalf("rescan Upsert failed: %v", err)
	}

	got, err := store.GetByUsername(ctx, "rescan_me")
	if err != nil {
		t.Fatalf("GetByUsername failed: %v", err)
	}
	if got == nil || got.Status != model.StatusAvailable || got.Details != updated.Details ||
		got.HTTPStatus != 200 || got.ProxyUsed != "direct" || got.LatencyMS != 85 ||
		!got.IsFourChar || got.CheckedAt != updated.CheckedAt {
		t.Fatalf("unexpected rescan row: %+v", got)
	}

	allCounts, err := store.CountByStatus(ctx, "")
	if err != nil {
		t.Fatalf("CountByStatus all failed: %v", err)
	}
	if allCounts[model.StatusAvailable] != 1 || allCounts[model.StatusRateLimited] != 0 {
		t.Fatalf("unexpected all counts: %+v", allCounts)
	}

	sess1, err := store.GetSessionResults(ctx, "sess-1")
	if err != nil {
		t.Fatalf("GetSessionResults sess-1 failed: %v", err)
	}
	if len(sess1) != 0 {
		t.Fatalf("expected 0 rows in sess-1 after overwrite, got %d", len(sess1))
	}

	sess2Counts, err := store.CountByStatus(ctx, "sess-2")
	if err != nil {
		t.Fatalf("CountByStatus sess-2 failed: %v", err)
	}
	if sess2Counts[model.StatusAvailable] != 1 {
		t.Fatalf("unexpected sess-2 counts: %+v", sess2Counts)
	}
}

func TestQueryFilterWildcardEscapingAndPagination(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	seed := []model.CheckResult{
		{Username: "alpha_one", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:01:00Z"},
		{Username: "alphaxone", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:02:00Z"},
		{Username: "alpha%two", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:03:00Z"},
		{Username: "alpha9two", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:04:00Z"},
		{Username: "beta_name", Status: model.StatusTaken, CheckedAt: "2026-05-01T10:05:00Z"},
		{Username: "gamma_name", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:05:00Z"},
	}
	for _, r := range seed {
		if err := store.Upsert(ctx, r, "sess-q"); err != nil {
			t.Fatalf("Upsert %s failed: %v", r.Username, err)
		}
	}

	// Literal underscore must NOT match "alphaxone".
	items, total, err := store.Query(ctx, "AVAILABLE", "alpha_", 10, 0)
	if err != nil {
		t.Fatalf("Query underscore failed: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Username != "alpha_one" {
		t.Fatalf("underscore wildcard leaked: total=%d items=%+v", total, items)
	}

	// Literal percent must NOT match "alpha9two".
	items, total, err = store.Query(ctx, "AVAILABLE", "alpha%", 10, 0)
	if err != nil {
		t.Fatalf("Query percent failed: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Username != "alpha%two" {
		t.Fatalf("percent wildcard leaked: total=%d items=%+v", total, items)
	}

	// Pagination + ordering (checked_at DESC, username ASC).
	items, total, err = store.Query(ctx, "AVAILABLE", "", 2, 1)
	if err != nil {
		t.Fatalf("Query pagination failed: %v", err)
	}
	if total != 5 {
		t.Fatalf("expected total=5, got %d", total)
	}
	if len(items) != 2 || items[0].Username != "alpha9two" || items[1].Username != "alpha%two" {
		t.Fatalf("unexpected page: %+v", items)
	}

	all, err := store.GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll failed: %v", err)
	}
	if len(all) != len(seed) {
		t.Fatalf("GetAll len=%d, want %d", len(all), len(seed))
	}
	// Tie-breaker on same checked_at: beta_name before gamma_name.
	if all[0].Username != "beta_name" || all[1].Username != "gamma_name" {
		t.Fatalf("unexpected tie-break order: %s, %s", all[0].Username, all[1].Username)
	}
}

func TestConcurrentUpsertAndQuery(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const writers = 8
	const perWriter = 40
	var wg sync.WaitGroup
	errCh := make(chan error, writers*2)

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				res := model.CheckResult{
					Username:  fmt.Sprintf("w%d_u%d", id, i),
					Status:    model.StatusAvailable,
					LatencyMS: int64(i),
					CheckedAt: "2026-05-01T10:00:00Z",
				}
				if err := store.Upsert(ctx, res, "sess-race"); err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, _, err := store.Query(ctx, "", "w", 50, 0); err != nil {
					errCh <- err
					return
				}
				if _, err := store.CountByStatus(ctx, "sess-race"); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}

	counts, err := store.CountByStatus(ctx, "sess-race")
	if err != nil {
		t.Fatalf("CountByStatus failed: %v", err)
	}
	if counts[model.StatusAvailable] != writers*perWriter {
		t.Fatalf("got %d rows, want %d", counts[model.StatusAvailable], writers*perWriter)
	}
}

func TestExporterAtomicFilesAndCSVInjection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "exports")
	exp, err := NewExporter(dir)
	if err != nil {
		t.Fatalf("NewExporter failed: %v", err)
	}

	// Empty results: JSON must be [] (not null), available.txt empty, CSV has header only.
	if err := exp.WriteAll(nil); err != nil {
		t.Fatalf("WriteAll(nil) failed: %v", err)
	}
	emptyJSON, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatalf("read empty json: %v", err)
	}
	if strings.TrimSpace(string(emptyJSON)) != "[]" {
		t.Fatalf("expected [], got %q", string(emptyJSON))
	}
	emptyTXT, err := os.ReadFile(filepath.Join(dir, "available.txt"))
	if err != nil {
		t.Fatalf("read empty txt: %v", err)
	}
	if len(emptyTXT) != 0 {
		t.Fatalf("expected empty available.txt, got %q", string(emptyTXT))
	}

	results := []model.CheckResult{
		{Username: "z_free", Status: model.StatusAvailable, Details: "=cmd|'/C calc'!A0", ProxyUsed: "@proxy", CheckedAt: "2026-05-01T10:00:00Z"},
		{Username: "a_free", Status: model.StatusAvailable, Details: "+SUM(A1:A2)", ProxyUsed: "-bad", CheckedAt: "2026-05-01T10:01:00Z"},
		{Username: "A_FREE", Status: model.StatusAvailable, Details: "\ttab", CheckedAt: "2026-05-01T10:02:00Z"},
		{Username: "taken_u", Status: model.StatusTaken, Details: "\rcr", CheckedAt: "2026-05-01T10:03:00Z"},
		{Username: "=evil", Status: model.StatusInvalid, Details: "normal", CheckedAt: "2026-05-01T10:04:00Z"},
		{Username: "@sum(1,1)", Status: model.StatusInvalid, Details: "double at", CheckedAt: "2026-05-01T10:05:00Z"},
	}

	if err := exp.WriteAll(results); err != nil {
		t.Fatalf("WriteAll failed: %v", err)
	}

	// Overwrite again to confirm atomic rename works on Windows.
	if err := exp.WriteAll(results); err != nil {
		t.Fatalf("second WriteAll failed: %v", err)
	}

	// Verify available.txt sorted and deduplicated.
	txtBytes, err := os.ReadFile(filepath.Join(dir, "available.txt"))
	if err != nil {
		t.Fatalf("read available.txt: %v", err)
	}
	if string(txtBytes) != "a_free\nz_free\n" {
		t.Fatalf("unexpected available.txt: %q", string(txtBytes))
	}

	// Verify CSV header and formula injection neutralization.
	csvBytes, err := os.ReadFile(filepath.Join(dir, "results.csv"))
	if err != nil {
		t.Fatalf("read results.csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != len(results)+1 {
		t.Fatalf("csv rows=%d, want %d", len(records), len(results)+1)
	}
	wantHeader := "username,status,details,http_status,proxy_used,latency_ms,is_four_char,checked_at"
	if strings.Join(records[0], ",") != wantHeader {
		t.Fatalf("header=%q, want %q", strings.Join(records[0], ","), wantHeader)
	}
	if records[1][2] != "'=cmd|'/C calc'!A0" {
		t.Fatalf("details '=' not neutralized: %q", records[1][2])
	}
	if records[1][4] != "'@proxy" {
		t.Fatalf("proxy_used '@' not neutralized: %q", records[1][4])
	}
	if records[2][2] != "'+SUM(A1:A2)" || records[2][4] != "'-bad" {
		t.Fatalf("'+/-' not neutralized: details=%q proxy=%q", records[2][2], records[2][4])
	}
	if records[3][2] != "'\ttab" {
		t.Fatalf("tab not neutralized: %q", records[3][2])
	}
	if records[4][2] != "'\rcr" {
		t.Fatalf("cr not neutralized: %q", records[4][2])
	}
	if records[5][0] != "'=evil" {
		t.Fatalf("username '=' not neutralized: %q", records[5][0])
	}
	if records[6][0] != "'@sum(1,1)" {
		t.Fatalf("username '@' not neutralized: %q", records[6][0])
	}

	// Verify JSON parses cleanly back to slice.
	jsonBytes, err := os.ReadFile(filepath.Join(dir, "results.json"))
	if err != nil {
		t.Fatalf("read results.json: %v", err)
	}
	var decoded []model.CheckResult
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if len(decoded) != len(results) {
		t.Fatalf("decoded json len=%d, want %d", len(decoded), len(results))
	}

	// Ensure no leftover temp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 export files, got %d: %v", len(entries), entries)
	}
}

func TestClearAll(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "clear.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Clearing an empty table returns 0 cleanly.
	deleted, err := store.ClearAll(ctx)
	if err != nil {
		t.Fatalf("ClearAll on empty store failed: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("expected 0 deleted on empty store, got %d", deleted)
	}

	seed := []model.CheckResult{
		{Username: "clear_one", Status: model.StatusAvailable, CheckedAt: "2026-05-01T10:00:00Z"},
		{Username: "clear_two", Status: model.StatusTaken, CheckedAt: "2026-05-01T10:01:00Z"},
		{Username: "clear_three", Status: model.StatusSold, CheckedAt: "2026-05-01T10:02:00Z"},
	}
	for _, r := range seed {
		if err := store.Upsert(ctx, r, "sess-clear"); err != nil {
			t.Fatalf("Upsert %s failed: %v", r.Username, err)
		}
	}

	deleted, err = store.ClearAll(ctx)
	if err != nil {
		t.Fatalf("ClearAll failed: %v", err)
	}
	if deleted != int64(len(seed)) {
		t.Fatalf("deleted=%d, want %d", deleted, len(seed))
	}

	items, total, err := store.Query(ctx, "", "", 100, 0)
	if err != nil {
		t.Fatalf("Query after ClearAll failed: %v", err)
	}
	if total != 0 || len(items) != 0 {
		t.Fatalf("expected 0 items after ClearAll, got total=%d items=%+v", total, items)
	}

	all, err := store.GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll after ClearAll failed: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("expected empty GetAll after ClearAll, got %d", len(all))
	}

	counts, err := store.CountByStatus(ctx, "")
	if err != nil {
		t.Fatalf("CountByStatus after ClearAll failed: %v", err)
	}
	if len(counts) != 0 {
		t.Fatalf("expected empty counts after ClearAll, got %+v", counts)
	}

	checked, err := store.IsChecked(ctx, "clear_one")
	if err != nil {
		t.Fatalf("IsChecked after ClearAll failed: %v", err)
	}
	if checked {
		t.Fatal("expected clear_one to be unchecked after ClearAll")
	}
}
