package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- the test server publishes an MD5 like Google Cloud Storage
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jarsight/jarsight/internal/finding"
)

// record builds an OSV record affecting one package.
func record(id, eco, name string, versions []string, events ...osvEvent) osvVuln {
	a := osvAffected{Versions: versions}
	a.Package.Ecosystem, a.Package.Name = eco, name
	if len(events) > 0 {
		a.Ranges = append(a.Ranges, struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		}{"ECOSYSTEM", events})
	}
	v := osvVuln{ID: id, Modified: "2026-12-01T00:00:00Z", Summary: id + " summary", Affected: []osvAffected{a}}
	v.DatabaseSpecific.Severity = "HIGH"
	return v
}

func TestAffects(t *testing.T) {
	const lib = "com.example:lib"
	pkg := osvPackage{"Maven", lib}
	tests := []struct {
		name    string
		v       osvVuln
		version string
		want    bool
	}{
		{"introduced 0, below fixed", record("A", "Maven", lib, nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "2.0"}), "1.9", true},
		{"at fixed", record("A", "Maven", lib, nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "2.0"}), "2.0", false},
		{"above fixed", record("A", "Maven", lib, nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "2.0"}), "2.0.1", false},
		{"Maven qualifier before release", record("A", "Maven", lib, nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "2.0"}), "2.0-rc1", true},
		{"Maven numeric order", record("A", "Maven", lib, nil, osvEvent{Introduced: "1.2"}, osvEvent{Fixed: "1.10"}), "1.9", true},
		{"below introduced", record("A", "Maven", lib, nil, osvEvent{Introduced: "1.5"}, osvEvent{Fixed: "2.0"}), "1.4", false},
		{"at last_affected", record("A", "Maven", lib, nil, osvEvent{Introduced: "1.0"}, osvEvent{LastAffected: "1.3"}), "1.3", true},
		{"above last_affected", record("A", "Maven", lib, nil, osvEvent{Introduced: "1.0"}, osvEvent{LastAffected: "1.3"}), "1.3.1", false},
		{"no fix", record("A", "Maven", lib, nil, osvEvent{Introduced: "1.0"}), "9.9", true},
		{"two ranges, second", record("A", "Maven", lib, nil,
			osvEvent{Introduced: "1.0"}, osvEvent{Fixed: "1.1"}, osvEvent{Introduced: "2.0"}, osvEvent{Fixed: "2.1"}), "2.0.5", true},
		{"two ranges, between", record("A", "Maven", lib, nil,
			osvEvent{Introduced: "1.0"}, osvEvent{Fixed: "1.1"}, osvEvent{Introduced: "2.0"}, osvEvent{Fixed: "2.1"}), "1.5", false},
		{"events out of order", record("A", "Maven", lib, nil, osvEvent{Fixed: "2.0"}, osvEvent{Introduced: "0"}), "1.0", true},
		{"listed version", record("A", "Maven", lib, []string{"3.1"}), "3.1", true},
		{"unlisted version", record("A", "Maven", lib, []string{"3.1"}), "3.2", false},
		{"other package", record("A", "Maven", "com.example:other", nil, osvEvent{Introduced: "0"}), "1.0", false},
		{"other ecosystem", record("A", "npm", lib, nil, osvEvent{Introduced: "0"}), "1.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := affects(&tt.v, pkg, tt.version); got != tt.want {
				t.Errorf("affects(%s) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
	// npm follows SemVer: a prerelease sorts before its release.
	v := record("B", "npm", "cordova-plugin-x", nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "1.2.0"})
	if !affects(&v, osvPackage{"npm", "cordova-plugin-x"}, "1.2.0-beta.1") || affects(&v, osvPackage{"npm", "cordova-plugin-x"}, "1.2.0") {
		t.Error("npm prerelease ordering")
	}
}

// exportServer serves all.zip files built from records, with the MD5
// header of Google Cloud Storage; corrupt makes the MD5 wrong.
func exportServer(t *testing.T, byEco map[string][]osvVuln, corrupt bool) *httptest.Server {
	t.Helper()
	zips := map[string][]byte{}
	for eco, recs := range byEco {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, v := range recs {
			w, err := zw.Create(v.ID + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		zips["/"+eco+"/all.zip"] = buf.Bytes()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := zips[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		sum := md5.Sum(data) // #nosec G401 -- see import
		if corrupt {
			sum[0]++
		}
		w.Header().Set("X-Goog-Hash", "crc32c=AAAAAA==,md5="+base64.StdEncoding.EncodeToString(sum[:]))
		w.Header().Set("Last-Modified", "Sat, 05 Dec 2026 19:03:24 GMT")
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestUpdateAndLookupDB(t *testing.T) {
	withdrawn := record("GHSA-gone", "Maven", "com.example:lib", nil, osvEvent{Introduced: "0"})
	withdrawn.Withdrawn = "2026-12-02T00:00:00Z"
	srv := exportServer(t, map[string][]osvVuln{
		"Maven": {
			record("GHSA-lib", "Maven", "com.example:lib", nil, osvEvent{Introduced: "0"}, osvEvent{Fixed: "2.0"}),
			record("GHSA-other", "Maven", "com.example:other", nil, osvEvent{Introduced: "0"}),
			withdrawn,
		},
		"npm": {record("GHSA-npm", "npm", "cordova-plugin-x", []string{"1.0.0"})},
	}, false)
	dir := t.TempDir()
	day := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	opts := UpdateOptions{BaseURL: srv.URL, Now: func() time.Time { return day }}

	info, err := UpdateDB(context.Background(), dir, []string{"Maven"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if e := info.Ecosystems["Maven"]; e.Records != 2 || !e.Downloaded.Equal(day) || e.Published.Year() != 2026 {
		t.Errorf("info = %+v", info)
	}

	comps := []finding.Component{
		{Type: finding.ComponentLibrary, Group: "com.example", Name: "lib", Version: "1.5", PURL: "pkg:maven/com.example/lib@1.5"},
		{Type: finding.ComponentLibrary, Group: "com.example", Name: "lib", Version: "2.0"},
		{Type: finding.ComponentCordovaPlugin, Name: "cordova-plugin-x", Version: "1.0.0"},
	}
	db, err := OpenDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	found, missing, err := LookupDB(db, comps)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].RuleID != "GHSA-lib" || found[0].Severity != finding.SeverityHigh ||
		found[0].Vulnerability.ComponentRef != "pkg:maven/com.example/lib@1.5" || !slices.Equal(missing, []string{"npm"}) {
		t.Errorf("found = %+v, missing = %v", found, missing)
	}

	// Adding npm keeps Maven.
	if _, err := UpdateDB(context.Background(), dir, []string{"npm"}, opts); err != nil {
		t.Fatal(err)
	}
	db, _ = OpenDB(dir)
	found, missing, err = LookupDB(db, comps)
	if err != nil || len(found) != 2 || len(missing) != 0 {
		t.Errorf("after npm: found = %d, missing = %v, err = %v", len(found), missing, err)
	}

	// A changed index is refused.
	if err := os.WriteFile(filepath.Join(dir, "Maven.json.gz"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LookupDB(db, comps); err == nil {
		t.Error("tampered index accepted")
	}
}

func TestUpdateDBErrors(t *testing.T) {
	good := map[string][]osvVuln{"Maven": {record("GHSA-lib", "Maven", "com.example:lib", nil, osvEvent{Introduced: "0"})}}
	tests := []struct {
		name string
		srv  *httptest.Server
		ecos []string
		want string
	}{
		{"corrupted download", exportServer(t, good, true), []string{"Maven"}, "MD5"},
		{"missing export", exportServer(t, good, false), []string{"npm"}, "404"},
		{"unsupported ecosystem", exportServer(t, good, false), []string{"PyPI"}, "unsupported"},
		{"no records", exportServer(t, map[string][]osvVuln{"Maven": nil}, false), []string{"Maven"}, "no records"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := UpdateDB(context.Background(), dir, tt.ecos, UpdateOptions{BaseURL: tt.srv.URL})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			// A failed update leaves no database and no temporary files.
			if _, err := OpenDB(dir); !errors.Is(err, ErrNoDB) {
				t.Errorf("OpenDB after failure: %v", err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("files left: %v", entries)
			}
		})
	}
}

func TestOpenDB(t *testing.T) {
	if _, err := OpenDB(""); !errors.Is(err, ErrNoDB) {
		t.Errorf("empty dir: %v", err)
	}
	if _, err := OpenDB(t.TempDir()); !errors.Is(err, ErrNoDB) {
		t.Errorf("no database: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, metadataFile), []byte(`{"schema": 99, "ecosystems": {"Maven": {}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDB(dir); err == nil || errors.Is(err, ErrNoDB) {
		t.Errorf("future schema: %v", err)
	}
}

func TestDefaultDBDir(t *testing.T) {
	t.Setenv("JARSIGHT_CACHE_DIR", "/cache")
	if got := DefaultDBDir(); got != filepath.Join("/cache", "db") {
		t.Errorf("DefaultDBDir = %q", got)
	}
}
