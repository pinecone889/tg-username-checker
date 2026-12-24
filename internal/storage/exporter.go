package storage

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/pinecone889/tg-username-checker/internal/model"
)

var csvHeader = []string{
	"username",
	"status",
	"details",
	"http_status",
	"proxy_used",
	"latency_ms",
	"is_four_char",
	"checked_at",
}

// Exporter atomically writes available.txt, results.csv, and results.json.
type Exporter struct {
	mu        sync.Mutex
	exportDir string
}

// NewExporter creates an Exporter targeting exportDir (defaulting to "exports")
// and creates the directory if it does not already exist.
func NewExporter(exportDir string) (*Exporter, error) {
	dir := strings.TrimSpace(exportDir)
	if dir == "" {
		dir = "exports"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("storage: create export dir: %w", err)
	}
	return &Exporter{exportDir: dir}, nil
}

// Dir returns the configured export directory.
func (e *Exporter) Dir() string {
	return e.exportDir
}

// WriteAll atomically writes available.txt, results.csv, and results.json inside exportDir.
func (e *Exporter) WriteAll(results []model.CheckResult) error {
	txtData := FormatAvailableTXT(results)
	csvData, err := FormatCSV(results)
	if err != nil {
		return fmt.Errorf("storage: format csv: %w", err)
	}
	jsonData, err := FormatJSON(results)
	if err != nil {
		return fmt.Errorf("storage: format json: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := os.MkdirAll(e.exportDir, 0o755); err != nil {
		return fmt.Errorf("storage: ensure export dir: %w", err)
	}

	files := []struct {
		name string
		data []byte
	}{
		{name: "available.txt", data: txtData},
		{name: "results.csv", data: csvData},
		{name: "results.json", data: jsonData},
	}
	for _, f := range files {
		if err := writeFileAtomic(filepath.Join(e.exportDir, f.name), f.data); err != nil {
			return fmt.Errorf("storage: write %s: %w", f.name, err)
		}
	}
	return nil
}

// FormatAvailableTXT returns sorted, deduplicated lowercase AVAILABLE usernames, one per line.
func FormatAvailableTXT(results []model.CheckResult) []byte {
	seen := make(map[string]struct{})
	names := make([]string, 0)
	for _, r := range results {
		if r.Status != model.StatusAvailable {
			continue
		}
		u := normalizeUsername(r.Username)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		names = append(names, u)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(names, "\n") + "\n")
}

// FormatCSV formats results as UTF-8 CSV with formula-injection neutralization.
func FormatCSV(results []model.CheckResult) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(csvHeader); err != nil {
		return nil, err
	}

	for _, r := range results {
		row := []string{
			sanitizeCSVField(r.Username),
			sanitizeCSVField(string(r.Status)),
			sanitizeCSVField(r.Details),
			strconv.Itoa(r.HTTPStatus),
			sanitizeCSVField(r.ProxyUsed),
			strconv.FormatInt(r.LatencyMS, 10),
			strconv.FormatBool(r.IsFourChar),
			sanitizeCSVField(r.CheckedAt),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FormatJSON formats results as a pretty-printed JSON array ([] when empty, never null).
func FormatJSON(results []model.CheckResult) ([]byte, error) {
	if results == nil {
		results = []model.CheckResult{}
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func sanitizeCSVField(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func writeFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".tmp-export-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
