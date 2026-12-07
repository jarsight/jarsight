package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/fixture"
)

var testInfo = BuildInfo{Version: "1.2.3", Commit: "abc1234", Date: "2026-12-05"}

// TestMain keeps the tests away from the user's cache (OSV records and the
// offline database).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "jarsight-cli-test-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("JARSIGHT_CACHE_DIR", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// writeTarget creates a dummy file to use as scan target.
func writeTarget(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(p, []byte("PK"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExecute(t *testing.T) {
	target := writeTarget(t)
	dir := t.TempDir()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string // substring
		wantStderr string // substring
	}{
		{"version command", []string{"version"}, 0, "jarsight version 1.2.3", ""},
		{"version flag", []string{"--version"}, 0, "commit: abc1234", ""},
		{"help", []string{"--help"}, 0, "scan", ""},
		{"scan help", []string{"scan", "--help"}, 0, "--exit-code", ""},
		{"unknown command", []string{"bogus"}, 1, "", "unknown command"},
		{"scan without target", []string{"scan"}, 1, "", "requires at least 1 arg"},
		{"scan two invalid targets", []string{"scan", target, target}, 1, "", "not a valid APK"},
		{"scan missing file", []string{"scan", filepath.Join(dir, "nope.apk")}, 1, "", "cannot read target"},
		{"scan directory", []string{"scan", dir}, 1, "", "not a regular file"},
		{"bad format", []string{"scan", "-f", "xml", target}, 1, "", "invalid --format"},
		{"bad severity", []string{"scan", "--severity", "SEVERE", target}, 1, "", "invalid --severity"},
		{"bad exit code", []string{"scan", "--exit-code", "300", target}, 1, "", "invalid --exit-code"},
		{"severity list rejected", []string{"scan", "--severity", "HIGH,CRITICAL", target}, 1, "", "invalid --severity"},
		{"unknown flag", []string{"scan", "--nope", target}, 1, "", "unknown flag"},
		{"target is not an APK", []string{"scan", target}, 1, "", "not a valid APK"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(testInfo, tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want substring %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want substring %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestScanFlagsValidate(t *testing.T) {
	target := writeTarget(t)
	base := scanFlags{format: FormatTable, severity: "UNKNOWN"}

	tests := []struct {
		name    string
		mutate  func(*scanFlags)
		check   func(*testing.T, *scanConfig)
		wantErr bool
	}{
		{
			name:   "defaults",
			mutate: func(*scanFlags) {},
			check: func(t *testing.T, c *scanConfig) {
				if c.Format != FormatTable || c.Output != "" || c.ExitCode != 0 || c.Offline {
					t.Errorf("unexpected defaults: %+v", c)
				}
				if c.MinSeverity != finding.SeverityUnknown {
					t.Errorf("min severity = %v, want UNKNOWN (report everything)", c.MinSeverity)
				}
			},
		},
		{
			name:   "format is case-insensitive",
			mutate: func(f *scanFlags) { f.format = "SARIF" },
			check: func(t *testing.T, c *scanConfig) {
				if c.Format != FormatSARIF {
					t.Errorf("format = %q, want %q", c.Format, FormatSARIF)
				}
			},
		},
		{
			name:   "dash output means stdout",
			mutate: func(f *scanFlags) { f.output = "-" },
			check: func(t *testing.T, c *scanConfig) {
				if c.Output != "" {
					t.Errorf("output = %q, want empty", c.Output)
				}
			},
		},
		{
			name: "all options",
			mutate: func(f *scanFlags) {
				f.format, f.output, f.severity, f.exitCode, f.offline = "cyclonedx", "sbom.json", "high", 2, true
			},
			check: func(t *testing.T, c *scanConfig) {
				want := scanConfig{Targets: []string{target}, Format: FormatCycloneDX, Output: "sbom.json",
					MinSeverity: finding.SeverityHigh, ExitCode: 2, Offline: true}
				if !slices.Equal(c.Targets, want.Targets) || c.Format != want.Format || c.Output != want.Output ||
					c.ExitCode != want.ExitCode || c.Offline != want.Offline || c.MinSeverity != want.MinSeverity {
					t.Errorf("config = %+v, want %+v", *c, want)
				}
			},
		},
		{name: "negative exit code", mutate: func(f *scanFlags) { f.exitCode = -1 }, wantErr: true},
		{name: "empty severity", mutate: func(f *scanFlags) { f.severity = "" }, wantErr: true},
		{
			name:   "ignored rules",
			mutate: func(f *scanFlags) { f.ignoreRules = []string{"JRS-MANIFEST-006", " CVE-2021-0341 "} },
			check: func(t *testing.T, c *scanConfig) {
				if !slices.Equal(c.IgnoreRules, []string{"JRS-MANIFEST-006", "CVE-2021-0341"}) {
					t.Errorf("ignore rules = %q", c.IgnoreRules)
				}
			},
		},
		{name: "invalid ignored rule", mutate: func(f *scanFlags) { f.ignoreRules = []string{"JRS MANIFEST"} }, wantErr: true},
		{name: "empty ignored rule", mutate: func(f *scanFlags) { f.ignoreRules = []string{""} }, wantErr: true},
		{
			name:   "mapping file",
			mutate: func(f *scanFlags) { f.mapping = target },
			check: func(t *testing.T, c *scanConfig) {
				if c.Mapping != target {
					t.Errorf("Mapping = %q", c.Mapping)
				}
			},
		},
		{name: "missing mapping file", mutate: func(f *scanFlags) { f.mapping = target + ".missing" }, wantErr: true},
		{name: "mapping is a directory", mutate: func(f *scanFlags) { f.mapping = t.TempDir() }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := base
			tt.mutate(&f)
			cfg, err := f.validate(target)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.check != nil {
				tt.check(t, cfg)
			}
		})
	}
}

// fakeOSV serves one critical vulnerability for every query and counts
// the requests it receives.
func fakeOSV(t *testing.T) *atomic.Int32 {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-OKHTTP","modified":"m"}]}]}`))
		case "/v1/vulns/TEST-OKHTTP":
			_, _ = w.Write([]byte(`{"id":"TEST-OKHTTP","modified":"m","summary":"Synthetic OkHttp issue",` +
				`"affected":[{"package":{"ecosystem":"Maven","name":"com.squareup.okhttp3:okhttp"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"9.9.9"}]}]}],` +
				`"database_specific":{"severity":"CRITICAL"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("JARSIGHT_OSV_URL", srv.URL)
	t.Setenv("JARSIGHT_CACHE_DIR", t.TempDir())
	return &requests
}

func TestScanOfflineMakesNoRequests(t *testing.T) {
	requests := fakeOSV(t)
	var stdout, stderr bytes.Buffer
	if code := Execute(testInfo, []string{"scan", "--offline", "--show-warnings", fixture.App(t)}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("--offline made %d requests", n)
	}
	if !strings.Contains(stdout.String(), "vulnerabilities not checked: --offline and no offline database") || strings.Contains(stdout.String(), "OSV.dev") {
		t.Errorf("stdout:\n%s", stdout.String())
	}
}

func TestScanOSVDown(t *testing.T) {
	t.Setenv("JARSIGHT_OSV_URL", "http://127.0.0.1:1")
	t.Setenv("JARSIGHT_CACHE_DIR", t.TempDir())
	var stdout, stderr bytes.Buffer
	code := Execute(testInfo, []string{"scan", fixture.App(t)}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "use --offline") || stdout.Len() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestScanEndToEnd(t *testing.T) {
	requests := fakeOSV(t)
	app := fixture.App(t)
	dir := t.TempDir()
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout []string
		wantStderr string
	}{
		{"table", []string{"scan", "--list-components", app}, 0,
			[]string{"com.example.demo 1.4.2", "Application is debuggable", "AWS", "Tracker: AppsFlyer", "okhttp", "Exodus Privacy",
				"CRITICAL    Synthetic OkHttp issue", "com.squareup.okhttp3:okhttp 4.12.0 (fixed in 9.9.9)", "OSV.dev"}, ""},
		{"json", []string{"scan", "-f", "json", app}, 0, []string{`"schemaVersion": 1`, `"version": "1.2.3"`, `"category": "tracker"`}, ""},
		{"exit code when findings at threshold", []string{"scan", "--exit-code", "3", "--severity", "high", app}, 3, []string{"Findings:"}, ""},
		{"exit code with critical vulnerability", []string{"scan", "--exit-code", "3", "--severity", "critical", "--ignore-rule", "JRS-SECRET-AWS-ACCESS-KEY-ID", app}, 3, []string{"Findings: 1"}, ""},
		{"exit code with nothing at threshold", []string{"scan", "--offline", "--exit-code", "3", "--severity", "critical", "--ignore-rule", "JRS-SECRET-AWS-ACCESS-KEY-ID", app}, 0, []string{"Findings: 0"}, ""},
		{"ignored rule does not fail the job", []string{"scan", "--exit-code", "3", "--severity", "critical", "--ignore-rule", "test-okhttp", "--ignore-rule", "JRS-SECRET-AWS-ACCESS-KEY-ID", app}, 0,
			[]string{"Findings: 0", "2 findings left out with --ignore-rule test-okhttp,JRS-SECRET-AWS-ACCESS-KEY-ID."}, ""},
		{"output file", []string{"scan", "-f", "json", "-o", filepath.Join(dir, "r.json"), app}, 0, nil, ""},
		{"unwritable output", []string{"scan", "-o", filepath.Join(dir, "missing", "r.txt"), app}, 1, nil, "cannot write report"},
		{"sarif", []string{"scan", "-f", "sarif", app}, 0, []string{`"version": "2.1.0"`, `"ruleId": "TEST-OKHTTP"`, `"security-severity": "9.5"`}, ""},
		{"cyclonedx", []string{"scan", "-f", "cyclonedx", app}, 0, []string{`"specVersion": "1.6"`, `"purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"`, `"id": "TEST-OKHTTP"`}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Execute(testInfo, tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			for _, w := range tt.wantStdout {
				if !strings.Contains(stdout.String(), w) {
					t.Errorf("stdout lacks %q:\n%s", w, stdout.String())
				}
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
			if strings.Contains(stdout.String(), "\x1b") {
				t.Errorf("escape sequence reached the output")
			}
			if tt.name == "table" {
				t.Log("\n" + stdout.String())
			}
		})
	}
	if requests.Load() == 0 {
		t.Error("the fake OSV server was never queried")
	}
	b, err := os.ReadFile(filepath.Join(dir, "r.json"))
	if err != nil || !bytes.Contains(b, []byte(`"packageName": "com.example.demo"`)) {
		t.Errorf("output file: %v %.200s", err, b)
	}
}
