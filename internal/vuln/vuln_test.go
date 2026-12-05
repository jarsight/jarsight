package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jarsight/jarsight/internal/finding"
)

func TestMain(m *testing.M) {
	retryDelay = time.Millisecond
	os.Exit(m.Run())
}

func TestCVSS3BaseScore(t *testing.T) {
	// Expected scores from the FIRST CVSS v3.1 calculator.
	tests := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N", 5.0},
		{"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
	}
	for _, tt := range tests {
		got, err := cvss3BaseScore(tt.vector)
		if err != nil || got != tt.want {
			t.Errorf("cvss3BaseScore(%s) = %v, %v; want %v", tt.vector, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AVN"} {
		if _, err := cvss3BaseScore(bad); err == nil {
			t.Errorf("cvss3BaseScore(%q): no error", bad)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	tests := []struct {
		score float64
		want  finding.Severity
	}{{0, finding.SeverityUnknown}, {0.1, finding.SeverityLow}, {3.9, finding.SeverityLow}, {4, finding.SeverityMedium},
		{6.9, finding.SeverityMedium}, {7, finding.SeverityHigh}, {8.9, finding.SeverityHigh}, {9, finding.SeverityCritical}}
	for _, tt := range tests {
		if got := severityFromScore(tt.score); got != tt.want {
			t.Errorf("severityFromScore(%v) = %v, want %v", tt.score, got, tt.want)
		}
	}
}

// fakeOSV is an in-memory OSV API. Records are synthetic.
type fakeOSV struct {
	mu       sync.Mutex
	vulns    map[string]map[string][]string // package -> version -> IDs
	records  map[string]map[string]any
	queries  []osvQuery
	gets     atomic.Int32
	failNext atomic.Int32    // number of requests to answer with 503
	pageSize int             // 0: no pagination
	hidden   map[string]bool // records listed by querybatch but missing from /v1/vulns
}

func newFakeOSV() *fakeOSV {
	rec := func(id, sev string, extra map[string]any) map[string]any {
		r := map[string]any{
			"id": id, "modified": "2026-01-01T00:00:00Z", "summary": "Summary of " + id,
			"details": "Details of " + id, "aliases": []string{"CVE-2099-0001"},
			"affected": []any{map[string]any{
				"package": map[string]any{"ecosystem": "Maven", "name": "com.example:lib"},
				"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "2.0.0"}}}},
			}},
			"references":        []any{map[string]any{"type": "WEB", "url": "https://example.com/" + id}, map[string]any{"type": "WEB", "url": "http://insecure.example.com"}},
			"database_specific": map[string]any{"severity": sev, "cwe_ids": []string{"CWE-79"}},
		}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	return &fakeOSV{
		vulns: map[string]map[string][]string{
			"com.example:lib":   {"1.0.0": {"TEST-1", "TEST-2", "TEST-3", "TEST-4", "TEST-1"}},
			"com.example:other": {"3.0": {"TEST-1"}},
		},
		records: map[string]map[string]any{
			"TEST-1": rec("TEST-1", "MODERATE", nil),
			"TEST-2": rec("TEST-2", "", map[string]any{"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}),
			"TEST-3": rec("TEST-3", "", map[string]any{"summary": "", "details": "First line\nmore"}),
			"TEST-4": rec("TEST-4", "HIGH", map[string]any{"withdrawn": "2026-02-01T00:00:00Z"}),
		},
	}
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.failNext.Load() > 0 {
		f.failNext.Add(-1)
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("User-Agent") != "jarsight-test" {
		http.Error(w, "bad user agent", http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		var req struct{ Queries []osvQuery }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.queries = append(f.queries, req.Queries...)
		f.mu.Unlock()
		type result struct {
			Vulns         []osvRef `json:"vulns,omitempty"`
			NextPageToken string   `json:"next_page_token,omitempty"`
		}
		var results []result
		for _, q := range req.Queries {
			ids := f.vulns[q.Package.Name][q.Version]
			var res result
			start := 0
			if q.PageToken != "" {
				start = int(q.PageToken[0] - '0')
			}
			end := len(ids)
			if f.pageSize > 0 && start+f.pageSize < end {
				end = start + f.pageSize
				res.NextPageToken = string(rune('0' + end))
			}
			for _, id := range ids[start:end] {
				res.Vulns = append(res.Vulns, osvRef{ID: id, Modified: f.records[id]["modified"].(string)})
			}
			results = append(results, res)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		f.gets.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		rec, ok := f.records[id]
		if !ok || f.hidden[id] {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(rec)
	default:
		http.NotFound(w, r)
	}
}

var testComponents = []finding.Component{
	{Type: finding.ComponentLibrary, Group: "com.example", Name: "lib", Version: "1.0.0", PURL: "pkg:maven/com.example/lib@1.0.0",
		Evidence: []finding.Evidence{{Method: "dex-string", Path: "classes2.dex"}}},
	{Type: finding.ComponentLibrary, Group: "com.example", Name: "other", Version: "3.0", PURL: "pkg:maven/com.example/other@3.0"},
	{Type: finding.ComponentLibrary, Group: "com.example", Name: "noversion"},
	{Type: finding.ComponentNative, Name: "openssl", Version: "1.1.1w"},
}

func lookup(t *testing.T, f *fakeOSV, cacheDir string) ([]finding.Finding, error) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return Lookup(context.Background(), testComponents, Options{BaseURL: srv.URL, CacheDir: cacheDir, UserAgent: "jarsight-test"})
}

func TestLookup(t *testing.T) {
	f := newFakeOSV()
	got, err := lookup(t, f, "")
	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, q := range f.queries {
		names = append(names, q.Package.Ecosystem+"/"+q.Package.Name+"@"+q.Version)
	}
	if want := []string{"Maven/com.example:lib@1.0.0", "Maven/com.example:other@3.0"}; !slices.Equal(names, want) {
		t.Errorf("queries = %v, want %v (no native or versionless components)", names, want)
	}

	type row struct {
		id, title, sev, comp, path string
	}
	var rows []row
	for _, fd := range got {
		rows = append(rows, row{fd.RuleID, fd.Title, fd.Severity.String(), fd.Vulnerability.ComponentRef, fd.Location.Path})
	}
	want := []row{
		{"TEST-1", "Summary of TEST-1", "MEDIUM", "pkg:maven/com.example/lib@1.0.0", "classes2.dex"},
		{"TEST-2", "Summary of TEST-2", "CRITICAL", "pkg:maven/com.example/lib@1.0.0", "classes2.dex"},
		{"TEST-3", "First line", "UNKNOWN", "pkg:maven/com.example/lib@1.0.0", "classes2.dex"},
		{"TEST-1", "Summary of TEST-1", "MEDIUM", "pkg:maven/com.example/other@3.0", ""},
	}
	if !slices.Equal(rows, want) {
		t.Errorf("findings:\n got %v\nwant %v", rows, want)
	}
	if f.gets.Load() != 4 {
		t.Errorf("%d record downloads, want 4 (one per distinct ID)", f.gets.Load())
	}

	fd := got[0]
	if fd.Category != finding.CategoryVulnerability || fd.Evidence != "com.example:lib 1.0.0 (fixed in 2.0.0)" ||
		!slices.Equal(fd.Vulnerability.FixedVersions, []string{"2.0.0"}) || !slices.Equal(fd.Vulnerability.Aliases, []string{"CVE-2099-0001"}) ||
		!slices.Equal(fd.CWE, []string{"CWE-79"}) || fd.Location.Detail != "com.example:lib@1.0.0" ||
		!slices.Equal(fd.References, []string{"https://osv.dev/vulnerability/TEST-1", "https://example.com/TEST-1"}) {
		t.Errorf("finding = %+v", fd)
	}
	if v := got[1].Vulnerability; v.CVSSScore != 9.8 || !strings.HasPrefix(v.CVSSVector, "CVSS:3.1/") {
		t.Errorf("CVSS = %q %v", v.CVSSVector, v.CVSSScore)
	}
	if got[3].Evidence != "com.example:other 3.0 (no fixed version known)" {
		t.Errorf("evidence = %q", got[3].Evidence)
	}
}

func TestLookupPagination(t *testing.T) {
	f := newFakeOSV()
	f.pageSize = 2
	got, err := lookup(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || len(f.queries) != 4 { // lib needs 3 pages, other 1
		t.Errorf("%d findings after %d queries", len(got), len(f.queries))
	}
}

func TestLookupCache(t *testing.T) {
	dir := t.TempDir()
	f := newFakeOSV()
	if _, err := lookup(t, f, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup(t, f, dir); err != nil {
		t.Fatal(err)
	}
	if n := f.gets.Load(); n != 4 {
		t.Errorf("%d downloads over two lookups, want 4 (second served from cache)", n)
	}
	// A modified record is downloaded again.
	f.records["TEST-2"]["modified"] = "2026-06-01T00:00:00Z"
	if _, err := lookup(t, f, dir); err != nil {
		t.Fatal(err)
	}
	if n := f.gets.Load(); n != 5 {
		t.Errorf("%d downloads, want 5", n)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tmp-") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
}

func TestCacheIgnoresBadEntries(t *testing.T) {
	c := &cache{dir: t.TempDir()}
	ref := osvRef{ID: "../../etc/passwd", Modified: "m"}
	if !strings.HasPrefix(c.path(ref.ID), c.dir) {
		t.Errorf("cache path escapes the directory: %s", c.path(ref.ID))
	}
	if err := os.WriteFile(c.path(ref.ID), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.load(ref) != nil {
		t.Error("loaded a corrupt entry")
	}
	c.store(&osvVuln{ID: "OTHER", Modified: "m"})
	if c.load(osvRef{ID: "OTHER", Modified: "m"}) == nil || c.load(osvRef{ID: "OTHER", Modified: "n"}) != nil {
		t.Error("cache ignores the modified timestamp")
	}
	var nilCache *cache
	nilCache.store(&osvVuln{ID: "X"})
	if nilCache.load(osvRef{ID: "X"}) != nil {
		t.Error("nil cache returned a record")
	}
}

func TestLookupRetriesAndErrors(t *testing.T) {
	t.Run("transient 503 is retried", func(t *testing.T) {
		f := newFakeOSV()
		f.failNext.Store(2)
		if _, err := lookup(t, f, ""); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("persistent 503 fails", func(t *testing.T) {
		f := newFakeOSV()
		f.failNext.Store(100)
		if _, err := lookup(t, f, ""); err == nil || !strings.Contains(err.Error(), "503") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing record fails", func(t *testing.T) {
		f := newFakeOSV()
		f.hidden = map[string]bool{"TEST-3": true}
		if _, err := lookup(t, f, ""); err == nil || !strings.Contains(err.Error(), "TEST-3") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("server down", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		_, err := Lookup(context.Background(), testComponents, Options{BaseURL: srv.URL})
		if err == nil {
			t.Error("no error")
		}
	})
	t.Run("nothing to query makes no request", func(t *testing.T) {
		_, err := Lookup(context.Background(), testComponents[2:], Options{BaseURL: "http://invalid.invalid"})
		if err != nil {
			t.Error(err)
		}
	})
}

func TestOSVPackageOf(t *testing.T) {
	tests := []struct {
		name string
		comp finding.Component
		want osvPackage
		ok   bool
	}{
		{"maven", finding.Component{Type: finding.ComponentLibrary, Group: "com.squareup.okhttp3", Name: "okhttp", Version: "4.12.0"},
			osvPackage{Ecosystem: "Maven", Name: "com.squareup.okhttp3:okhttp"}, true},
		{"cordova plugin", finding.Component{Type: finding.ComponentCordovaPlugin, Name: "cordova-plugin-file", Version: "7.0.0"},
			osvPackage{Ecosystem: "npm", Name: "cordova-plugin-file"}, true},
		{"no version", finding.Component{Type: finding.ComponentCordovaPlugin, Name: "cordova-plugin-file"}, osvPackage{}, false},
		{"library without group", finding.Component{Type: finding.ComponentLibrary, Name: "variant", Version: "1.0"}, osvPackage{}, false},
		{"javascript uses built-in data", finding.Component{Type: finding.ComponentJavaScript, Name: "jquery", Version: "1.12.4"}, osvPackage{}, false},
		{"native", finding.Component{Type: finding.ComponentNative, Name: "openssl", Version: "1.1.1w"}, osvPackage{}, false},
	}
	for _, tt := range tests {
		got, ok := osvPackageOf(tt.comp)
		if got != tt.want || ok != tt.ok {
			t.Errorf("%s: got %+v, %v", tt.name, got, ok)
		}
	}
}
