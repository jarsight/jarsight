// Package scan runs every static analyzer on a package and merges their
// results into a finding.Result.
package scan

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/framework"
	"github.com/jarsight/jarsight/internal/inventory"
	"github.com/jarsight/jarsight/internal/jslibs"
	"github.com/jarsight/jarsight/internal/manifest"
	"github.com/jarsight/jarsight/internal/secrets"
	"github.com/jarsight/jarsight/internal/signing"
	"github.com/jarsight/jarsight/internal/trackers"
	"github.com/jarsight/jarsight/internal/vuln"
)

// Options configures a scan.
type Options struct {
	// Limits bounds what is read from the archive; zero fields take the
	// defaults of apk.DefaultLimits.
	Limits apk.Limits
	// Offline skips the vulnerability lookup, the only network access.
	Offline bool
	// Vuln configures the vulnerability lookup.
	Vuln vuln.Options
}

// Run scans the APK at path. It fails if the file cannot be opened as an
// APK or if the vulnerability lookup fails; problems met by the static
// analyzers become warnings, so that one broken or hostile file does not
// hide the rest of the results.
func Run(ctx context.Context, path string, opts Options) (*finding.Result, error) {
	pkg, err := apk.Open(path, opts.Limits)
	if err != nil {
		return nil, err
	}
	defer pkg.Close()

	res := &finding.Result{
		Target:     finding.Target{Path: path, SHA256: pkg.SHA256, Size: pkg.Size},
		Components: []finding.Component{},
		Findings:   []finding.Finding{},
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	// analyzer runs fn in its own goroutine. fn returns a function that
	// merges its results into res, called under the lock.
	analyzer := func(name string, fn func() func()) {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					res.Warnings = append(res.Warnings, finding.Warning{
						Message: fmt.Sprintf("internal error in the %s analyzer; its results are missing. Please report this bug: %v", name, r),
					})
					mu.Unlock()
				}
			}()
			merge := fn()
			mu.Lock()
			defer mu.Unlock()
			merge()
		})
	}

	analyzer("manifest", func() func() {
		m, err := manifest.Analyze(pkg)
		return func() {
			if err != nil {
				res.Warnings = append(res.Warnings, finding.Warning{Path: apk.ManifestPath, Message: fmt.Sprintf("manifest checks skipped: %v", err)})
				return
			}
			t := &res.Target
			t.PackageName, t.VersionName, t.VersionCode = m.Manifest.Package, m.Manifest.VersionName, m.Manifest.VersionCode
			t.MinSDK, t.TargetSDK = m.Manifest.MinSDK, m.Manifest.TargetSDK
			res.Findings = append(res.Findings, m.Findings...)
			res.Warnings = append(res.Warnings, m.Warnings...)
		}
	})
	analyzer("framework", func() func() {
		fw := framework.Analyze(pkg)
		return func() {
			res.Target.Frameworks = fw.Frameworks
			res.Findings = append(res.Findings, fw.Findings...)
			res.Warnings = append(res.Warnings, fw.Warnings...)
		}
	})
	analyzer("signing", func() func() {
		sig := signing.Analyze(pkg)
		return func() {
			res.Target.Signing = sig.Signing
			res.Findings = append(res.Findings, sig.Findings...)
			res.Warnings = append(res.Warnings, sig.Warnings...)
		}
	})
	analyzer("inventory", func() func() {
		inv := inventory.Collect(pkg)
		return func() {
			res.Components = append(res.Components, inv.Components...)
			res.Warnings = append(res.Warnings, inv.Warnings...)
		}
	})
	analyzer("secrets", func() func() {
		sec := secrets.Scan(pkg)
		return func() {
			res.Findings = append(res.Findings, sec.Findings...)
			res.Warnings = append(res.Warnings, sec.Warnings...)
		}
	})
	usedRetire := false
	analyzer("javascript", func() func() {
		js := jslibs.Scan(pkg)
		return func() {
			res.Components = append(res.Components, js.Components...)
			res.Findings = append(res.Findings, js.Findings...)
			res.Warnings = append(res.Warnings, js.Warnings...)
			usedRetire = slices.ContainsFunc(js.Components, func(c finding.Component) bool {
				return c.Type == finding.ComponentJavaScript
			})
		}
	})
	analyzer("trackers", func() func() {
		trk := trackers.Scan(pkg)
		return func() {
			res.Findings = append(res.Findings, trk.Findings...)
			res.Warnings = append(res.Warnings, trk.Warnings...)
		}
	})
	wg.Wait()

	// Archive anomalies are collected while the analyzers read entries.
	for _, w := range pkg.Warnings() {
		res.Warnings = append(res.Warnings, finding.Warning{Path: w.Entry, Message: w.Message})
	}
	res.Notices = []string{trackers.Attribution()}
	if usedRetire {
		res.Notices = append(res.Notices, jslibs.Attribution())
	}

	if opts.Offline {
		res.Warnings = append(res.Warnings, finding.Warning{Message: "online vulnerability lookup skipped (--offline); only JavaScript libraries were checked, with built-in data"})
	} else {
		vulns, err := vuln.Lookup(ctx, res.Components, opts.Vuln)
		if err != nil {
			return nil, fmt.Errorf("vulnerability lookup failed (use --offline to scan without it): %w", err)
		}
		res.Findings = append(res.Findings, vulns...)
		res.Notices = append(res.Notices, vuln.Notice)
	}

	res.Warnings = dedupWarnings(res.Warnings)
	res.Sort()
	return res, nil
}

// dedupWarnings drops repeated warnings (several analyzers read the same
// files) and orders them by path for deterministic output.
func dedupWarnings(ws []finding.Warning) []finding.Warning {
	seen := map[finding.Warning]bool{}
	out := ws[:0]
	for _, w := range ws {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	slices.SortStableFunc(out, func(a, b finding.Warning) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Message, b.Message))
	})
	return out
}
