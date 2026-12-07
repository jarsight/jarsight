package scan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/testutil/apkgen"
	"github.com/jarsight/jarsight/internal/testutil/fixture"
	"github.com/jarsight/jarsight/internal/vuln"
)

func TestRun(t *testing.T) {
	res, err := Run(context.Background(), []string{fixture.App(t)}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	tg := res.Target
	if tg.PackageName != "com.example.demo" || tg.VersionName != "1.4.2" || tg.VersionCode != "7" ||
		tg.MinSDK != 24 || tg.TargetSDK != 34 || len(tg.SHA256) != 64 || tg.Size == 0 {
		t.Errorf("target = %+v", tg)
	}

	var comps []string
	for _, c := range res.Components {
		comps = append(comps, c.Name+"@"+c.Version)
	}
	for _, want := range []string{"okhttp@4.12.0", "openssl@1.1.1w"} {
		if !slices.Contains(comps, want) {
			t.Errorf("components %v lack %s", comps, want)
		}
	}

	cats := map[finding.Category]int{}
	for _, f := range res.Findings {
		cats[f.Category]++
	}
	for _, c := range []finding.Category{finding.CategoryManifest, finding.CategorySecret, finding.CategoryTracker} {
		if cats[c] == 0 {
			t.Errorf("no %s findings: %+v", c, res.Findings)
		}
	}
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.Help, "https://jarsight.dev/docs/rules/#JRS-") {
			t.Errorf("%s: help = %q", f.RuleID, f.Help)
		}
	}
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i-1].Severity < res.Findings[i].Severity {
			t.Errorf("findings not sorted by severity")
		}
	}
	if len(res.Notices) != 1 || !strings.Contains(res.Notices[0], "Exodus Privacy") {
		t.Errorf("notices = %q", res.Notices)
	}
	// The fixture is not signed.
	if len(res.Warnings) != 2 || !strings.Contains(res.Warnings[0].Message, "not signed") ||
		!strings.Contains(res.Warnings[1].Message, "--offline and no offline database") || res.Target.Signing != nil {
		t.Errorf("warnings = %v", res.Warnings)
	}
}

func TestRunOnline(t *testing.T) {
	var queries atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			queries.Add(1)
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"TEST-9","modified":"m"}]}]}`))
		case "/v1/vulns/TEST-9":
			_, _ = w.Write([]byte(`{"id":"TEST-9","modified":"m","summary":"Bad","database_specific":{"severity":"CRITICAL"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Run(context.Background(), []string{fixture.App(t)}, Options{Vuln: vuln.Options{BaseURL: srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(res.Findings, func(f finding.Finding) bool { return f.RuleID == "TEST-9" })
	if queries.Load() != 1 || i < 0 || res.Findings[i].Severity != finding.SeverityCritical {
		t.Errorf("findings = %+v", res.Findings)
	}
	if !slices.Contains(res.Notices, vuln.Notice) {
		t.Errorf("notices = %q", res.Notices)
	}

	srv.Close()
	if _, err := Run(context.Background(), []string{fixture.App(t)}, Options{Vuln: vuln.Options{BaseURL: srv.URL}}); err == nil ||
		!strings.Contains(err.Error(), "--offline") {
		t.Errorf("err = %v, want a lookup error suggesting --offline", err)
	}
}

func TestRunDegrades(t *testing.T) {
	// A broken manifest and DEX: the other analyzers still run, problems
	// are reported once each.
	path := apkgen.New().
		Add("AndroidManifest.xml", []byte("not binary xml")).
		Add("classes.dex", []byte("broken")).
		AddStored("lib/x86/libcrypto.so", []byte("OpenSSL 3.0.2 15 Mar 2022")).
		WriteFile(t)
	res, err := Run(context.Background(), []string{path}, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Components) != 1 {
		t.Errorf("components = %+v", res.Components)
	}
	var manifestSkipped bool
	seen := map[finding.Warning]bool{}
	for _, w := range res.Warnings {
		if seen[w] {
			t.Errorf("duplicate warning %+v", w)
		}
		seen[w] = true
		manifestSkipped = manifestSkipped || strings.Contains(w.Message, "manifest checks skipped")
	}
	if !manifestSkipped {
		t.Errorf("warnings = %+v", res.Warnings)
	}
}

func TestRunNotAPK(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.apk")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), []string{p}, Options{Offline: true}); !errors.Is(err, apk.ErrNotAPK) {
		t.Errorf("err = %v, want ErrNotAPK", err)
	}
}
