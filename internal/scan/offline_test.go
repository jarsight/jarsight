package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jarsight/jarsight/internal/testutil/fixture"
	"github.com/jarsight/jarsight/internal/vuln"
)

func TestRunOfflineDB(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("TEST-1.json")
	_, _ = w.Write([]byte(`{"id": "TEST-1", "modified": "2026-12-01T00:00:00Z", "affected": [{"package":
		{"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"}, "versions": ["4.12.0"]}]}`))
	_ = zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(buf.Bytes()) }))
	defer srv.Close()
	dir := t.TempDir()
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := vuln.UpdateDB(context.Background(), dir, []string{"Maven"},
		vuln.UpdateOptions{BaseURL: srv.URL, Now: func() time.Time { return day }}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		now       time.Time
		wantStale bool
	}{
		{"fresh", day.Add(6 * 24 * time.Hour), false},
		{"stale", day.Add(10 * 24 * time.Hour), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Run(context.Background(), []string{fixture.App(t)},
				Options{Offline: true, DBDir: dir, Now: func() time.Time { return tt.now }})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, f := range res.Findings {
				found = found || (f.RuleID == "TEST-1" && f.MAS != nil && f.MAS.MASVS[0] == "MASVS-CODE-3")
			}
			stale := false
			for _, w := range res.Warnings {
				stale = stale || strings.Contains(w.Message, "10 days old")
			}
			if !found || stale != tt.wantStale || !strings.Contains(strings.Join(res.Notices, " "), "2026-12-01") {
				t.Errorf("found %v, stale %v; warnings %v; notices %v", found, stale, res.Warnings, res.Notices)
			}
		})
	}

	// A damaged database fails the scan instead of looking clean.
	if err := os.WriteFile(filepath.Join(dir, "Maven.json.gz"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), []string{fixture.App(t)}, Options{Offline: true, DBDir: dir}); err == nil {
		t.Error("damaged database accepted")
	}
}
