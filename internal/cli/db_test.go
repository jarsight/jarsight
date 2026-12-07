package cli

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarsight/jarsight/internal/testutil/fixture"
)

// fakeExport serves a Maven all.zip with one record affecting the
// fixture's OkHttp 4.12.0.
func fakeExport(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("TEST-OFFLINE.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"id": "TEST-OFFLINE", "modified": "2026-12-01T00:00:00Z", "summary": "Synthetic offline issue",
		"affected": [{"package": {"ecosystem": "Maven", "name": "com.squareup.okhttp3:okhttp"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.0.0"}]}]}],
		"database_specific": {"severity": "HIGH"}}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Maven/all.zip" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	t.Setenv("JARSIGHT_OSV_EXPORT_URL", srv.URL)
}

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Execute(testInfo, args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestDBAndOfflineScan(t *testing.T) {
	fakeExport(t)
	// The fake OSV API must not be called with --offline.
	requests := fakeOSV(t)
	dir := t.TempDir()
	app := fixture.App(t)

	if code, _, stderr := run(t, "db", "status", "--db-dir", dir); code != 1 || !strings.Contains(stderr, "no offline vulnerability database") {
		t.Errorf("status before update: %d %q", code, stderr)
	}
	code, stdout, stderr := run(t, "db", "update", "--db-dir", dir)
	if code != 0 || !strings.Contains(stdout, "Maven") || !strings.Contains(stdout, "1 records") || !strings.Contains(stdout, "OSV.dev") {
		t.Fatalf("update: %d\n%s\n%s", code, stdout, stderr)
	}
	if code, _, stderr := run(t, "db", "update", "--db-dir", dir, "--ecosystem", "PyPI"); code != 1 || !strings.Contains(stderr, "invalid --ecosystem") {
		t.Errorf("bad ecosystem: %d %q", code, stderr)
	}
	if code, stdout, _ := run(t, "db", "status", "--db-dir", dir); code != 0 || !strings.Contains(stdout, "1 records") {
		t.Errorf("status: %d %q", code, stdout)
	}

	code, stdout, stderr = run(t, "scan", "--offline", "--db-dir", dir, "--show-warnings", app)
	if code != 0 || !strings.Contains(stdout, "Synthetic offline issue") || !strings.Contains(stdout, "Offline database downloaded on") ||
		strings.Contains(stdout, "vulnerabilities not checked") {
		t.Errorf("offline scan: %d\n%s\n%s", code, stdout, stderr)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("--offline made %d requests to the OSV API", n)
	}
}

func TestScanConfigFile(t *testing.T) {
	fakeExport(t)
	app := fixture.App(t)
	dir := t.TempDir()
	if code, _, stderr := run(t, "db", "update", "--db-dir", filepath.Join(dir, "db")); code != 0 {
		t.Fatal(stderr)
	}
	cfg := `format: json
offline: true
db-dir: db
severity: high
exit-code: 4
ignore:
  - id: JRS-SECRET-AWS-ACCESS-KEY-ID
    reason: test key, revoked
  - id: TEST-OFFLINE
    expires: 2020-01-01
`
	if err := os.WriteFile(filepath.Join(dir, ".jarsight.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	tests := []struct {
		name     string
		args     []string
		wantCode int
		want     []string
		notWant  []string
	}{
		{"options from the file", []string{"scan", app}, 4,
			[]string{`"schemaVersion"`, `"ruleId": "TEST-OFFLINE"`, "the ignore entry for TEST-OFFLINE expired on 2020-01-01",
				"left out with --ignore-rule and .jarsight.yaml JRS-SECRET-AWS-ACCESS-KEY-ID"},
			[]string{`"ruleId": "JRS-SECRET-AWS-ACCESS-KEY-ID"`}},
		{"flags take precedence", []string{"scan", "--format", "table", "--exit-code", "0", app}, 0,
			[]string{"Findings:", "Synthetic offline issue"}, []string{`"schemaVersion"`}},
		{"another file", []string{"scan", "--config", filepath.Join(dir, "missing.yaml"), app}, 1, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := run(t, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr)
			}
			for _, w := range tt.want {
				if !strings.Contains(stdout, w) {
					t.Errorf("stdout lacks %q:\n%s", w, stdout)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(stdout, w) {
					t.Errorf("stdout has %q", w)
				}
			}
		})
	}

	if err := os.WriteFile(filepath.Join(dir, ".jarsight.yaml"), []byte("formt: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := run(t, "scan", app); code != 1 || !strings.Contains(stderr, "configuration file") || !strings.Contains(stderr, "formt") {
		t.Errorf("typo in the file: %d %q", code, stderr)
	}
}
