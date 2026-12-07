// Package scan runs every static analyzer on a package and merges their
// results into a finding.Result.
package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/cleartext"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/framework"
	"github.com/jarsight/jarsight/internal/hardening"
	"github.com/jarsight/jarsight/internal/inventory"
	"github.com/jarsight/jarsight/internal/jslibs"
	"github.com/jarsight/jarsight/internal/manifest"
	"github.com/jarsight/jarsight/internal/rules"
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
	// Offline makes no network access: vulnerabilities are looked up in
	// the offline database in DBDir, if there is one.
	Offline bool
	// DBDir is the offline vulnerability database ("jarsight db update").
	DBDir string
	// Now defaults to time.Now; it dates the offline database.
	Now func() time.Time
	// Vuln configures the vulnerability lookup.
	Vuln vuln.Options
	// Mapping is the path of the app's R8/ProGuard mapping file
	// (mapping.txt), to recognize classes renamed by obfuscation. App
	// bundles carry their own, used when Mapping is empty.
	Mapping string
}

// Run scans an app: one APK, a base APK and its split APKs, a file holding
// them (.apks, .xapk, .apkm...), or an Android App Bundle (.aab). It fails
// if the files cannot be opened or do not form one app, if the mapping
// file belongs to another build, or if the vulnerability lookup fails;
// problems met by the static analyzers become warnings, so that one broken
// or hostile file does not hide the rest of the results.
func Run(ctx context.Context, paths []string, opts Options) (*finding.Result, error) {
	a, err := load(paths, opts.Limits)
	if err != nil {
		return nil, err
	}
	defer a.close()

	res := &finding.Result{
		Components: []finding.Component{},
		Findings:   []finding.Finding{},
	}
	t := &res.Target
	if a.file != nil {
		t.Path, t.SHA256, t.Size = paths[0], a.file.SHA256, a.file.Size
	} else {
		t.Path, t.SHA256, t.Size = a.base.pkg.Path, a.base.pkg.SHA256, a.base.pkg.Size
	}
	t.Format = finding.FormatAPK
	if a.bundle != nil {
		t.Format = finding.FormatAAB
	}

	m, mws, err := useMapping(a, opts.Mapping)
	if err != nil {
		return nil, err
	}
	t.Mapping = m
	res.Warnings = append(res.Warnings, mws...)

	// Paths in reports are paths in the files given: inside an app bundle,
	// the module's own (base/dex/classes.dex); with several APKs, the
	// APK's name and "!" (split_config.arm64_v8a.apk!lib/...).
	multi := len(a.splits) > 0
	loc := func(in *input) func(string) string {
		return func(p string) string {
			switch {
			case p == "":
				return p
			case in.pkg.IsModule():
				return in.pkg.EntryPath(p)
			case multi:
				return in.name + "!" + p
			}
			return p
		}
	}

	usedRetire, usedGitleaks := false, false
	var policy *manifest.Result
	var urls []secrets.URL
	for _, in := range a.inputs() {
		part, x := analyze(in, in == a.base)
		usedRetire = usedRetire || x.retire
		usedGitleaks = usedGitleaks || x.gitleaks
		if x.manifest != nil {
			policy = x.manifest
		}
		at := loc(in)
		for _, u := range x.urls {
			u.Path = at(u.Path)
			urls = append(urls, u)
		}
		merge(res, part, at, in == a.base, in.name)
		switch {
		case in == a.base:
		case a.bundle != nil:
			t.Modules = append(t.Modules, in.name)
		default:
			t.Splits = append(t.Splits, in.name)
		}
	}
	if a.bundle != nil {
		bundleExtras(a.bundle, res)
	}
	if policy != nil {
		if f := cleartext.Check(dedupURLs(urls), policy.CleartextPermitted); f != nil {
			res.Findings = append(res.Findings, *f)
		}
	}
	for _, c := range a.containers {
		for _, w := range c.Warnings() {
			res.Warnings = append(res.Warnings, finding.Warning{Path: w.Entry, Message: w.Message})
		}
	}
	res.Components = finding.DropUnversioned(mergeComponents(res.Components))

	res.Notices = []string{trackers.Attribution()}
	if usedRetire {
		res.Notices = append(res.Notices, jslibs.Attribution())
	}
	if usedGitleaks {
		res.Notices = append(res.Notices, secrets.Attribution())
	}

	if opts.Offline {
		if err := lookupOffline(res, opts); err != nil {
			return nil, err
		}
	} else {
		vulns, err := vuln.Lookup(ctx, res.Components, opts.Vuln)
		if err != nil {
			return nil, fmt.Errorf("vulnerability lookup failed (use --offline to scan without it): %w", err)
		}
		res.Findings = append(res.Findings, vulns...)
		res.Notices = append(res.Notices, vuln.Notice)
	}

	for i := range res.Findings {
		res.Findings[i].Help = rules.DocURL(res.Findings[i].RuleID)
		res.Findings[i].MAS = rules.MAS(&res.Findings[i])
	}
	res.Warnings = dedupWarnings(res.Warnings)
	res.Sort()
	return res, nil
}

// extras are analysis results that are combined across APKs before they
// become findings.
type extras struct {
	// retire is whether Retire.js data was used, and gitleaks whether a
	// secret rule imported from gitleaks found something.
	retire, gitleaks bool
	// manifest is the base APK's manifest analysis, nil for splits or if
	// the manifest could not be read.
	manifest *manifest.Result
	urls     []secrets.URL
}

// analyze runs the analyzers on one APK. The manifest, signature and
// Cordova checks run on the base APK only: a split has a minimal manifest
// of its own and must be signed like the base.
func analyze(in *input, base bool) (*finding.Result, extras) {
	pkg := in.pkg
	res := &finding.Result{}
	var x extras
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

	if base {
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
				t.Permissions = manifest.Classify(m.Manifest.UsesPermissions)
				x.manifest = m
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
	} else {
		analyzer("framework", func() func() {
			fw := framework.Detect(pkg)
			return func() { res.Target.Frameworks = fw }
		})
	}
	analyzer("signing", func() func() {
		if pkg.IsModule() {
			// The app bundle's signature is read once, for the bundle.
			return func() {}
		}
		sig := signing.Analyze(pkg)
		return func() {
			res.Target.Signing = sig.Signing
			if base {
				res.Findings = append(res.Findings, sig.Findings...)
				res.Warnings = append(res.Warnings, sig.Warnings...)
			}
		}
	})
	analyzer("inventory", func() func() {
		// The native libraries are decompressed once, for the inventory
		// and the hardening checks.
		hc := hardening.NewChecker()
		inv := inventory.CollectWith(pkg, inventory.Options{Native: hc.Check})
		hf, hw := hc.Result()
		return func() {
			res.Components = append(res.Components, inv.Components...)
			res.Warnings = append(res.Warnings, inv.Warnings...)
			res.Findings = append(res.Findings, hf...)
			res.Warnings = append(res.Warnings, hw...)
		}
	})
	analyzer("secrets", func() func() {
		sec := secrets.Scan(pkg)
		return func() {
			res.Findings = append(res.Findings, sec.Findings...)
			res.Warnings = append(res.Warnings, sec.Warnings...)
			x.urls = sec.URLs
			x.gitleaks = sec.UsedImported
		}
	})
	analyzer("javascript", func() func() {
		js := jslibs.Scan(pkg)
		return func() {
			res.Components = append(res.Components, js.Components...)
			res.Findings = append(res.Findings, js.Findings...)
			res.Warnings = append(res.Warnings, js.Warnings...)
			x.retire = slices.ContainsFunc(js.Components, func(c finding.Component) bool {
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
	return res, x
}

// dedupURLs keeps the first URL of each host, adding up the counts.
func dedupURLs(urls []secrets.URL) []secrets.URL {
	index := map[string]int{}
	var out []secrets.URL
	for _, u := range urls {
		if i, ok := index[u.Host]; ok {
			out[i].Count += u.Count
			continue
		}
		index[u.Host] = len(out)
		out = append(out, u)
	}
	return out
}

// merge adds the results of one APK or bundle module to res, with paths
// translated by at.
func merge(res, part *finding.Result, at func(string) string, base bool, name string) {
	for _, f := range part.Findings {
		f.Location.Path = at(f.Location.Path)
		res.Findings = append(res.Findings, f)
	}
	for _, w := range part.Warnings {
		w.Path = at(w.Path)
		res.Warnings = append(res.Warnings, w)
	}
	for _, c := range part.Components {
		ev := make([]finding.Evidence, len(c.Evidence))
		for i, e := range c.Evidence {
			e.Path = at(e.Path)
			ev[i] = e
		}
		c.Evidence = ev
		res.Components = append(res.Components, c)
	}

	t, pt := &res.Target, &part.Target
	if pt.PackageName != "" {
		t.PackageName, t.VersionName, t.VersionCode = pt.PackageName, pt.VersionName, pt.VersionCode
		t.MinSDK, t.TargetSDK = pt.MinSDK, pt.TargetSDK
		t.Permissions = pt.Permissions
	}
	for _, fw := range pt.Frameworks {
		if !slices.ContainsFunc(t.Frameworks, func(x finding.Framework) bool { return x.Name == fw.Name }) {
			fw.Evidence = at(fw.Evidence)
			t.Frameworks = append(t.Frameworks, fw)
		}
	}
	switch {
	case base:
		t.Signing = pt.Signing
	case !sameSigners(t.Signing, pt.Signing):
		res.Warnings = append(res.Warnings, finding.Warning{Path: name,
			Message: "split APK not signed with the base APK's certificates; Android refuses to install such a set"})
	}
}

func sameSigners(a, b *finding.Signing) bool {
	if a == nil || b == nil {
		return a == b
	}
	fp := func(s *finding.Signing) []string {
		var out []string
		for _, c := range s.Certificates {
			out = append(out, c.SHA256)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(fp(a), fp(b))
}

// mergeComponents joins components found in several APKs, keeping all
// their evidence, in first-seen order.
func mergeComponents(cs []finding.Component) []finding.Component {
	out := cs[:0]
	index := map[string]int{}
	for _, c := range cs {
		key := string(c.Type) + "\x00" + c.Group + "\x00" + c.Name + "\x00" + c.Version
		if i, ok := index[key]; ok {
			out[i].Evidence = append(out[i].Evidence, c.Evidence...)
			continue
		}
		index[key] = len(out)
		out = append(out, c)
	}
	return out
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

// lookupOffline looks up vulnerabilities in the offline database. Without
// one, the scan goes on with a warning, as before databases existed.
func lookupOffline(res *finding.Result, opts Options) error {
	db, err := vuln.OpenDB(opts.DBDir)
	if errors.Is(err, vuln.ErrNoDB) {
		res.Warnings = append(res.Warnings, finding.Warning{Message: "vulnerabilities not checked: --offline and no offline " +
			"database (create one with \"jarsight db update\"); only JavaScript libraries were checked, with built-in data"})
		return nil
	}
	if err != nil {
		return fmt.Errorf("offline vulnerability database in %s (run \"jarsight db update\"): %w", opts.DBDir, err)
	}
	vulns, missing, err := vuln.LookupDB(db, res.Components)
	if err != nil {
		return err
	}
	res.Findings = append(res.Findings, vulns...)
	for _, eco := range missing {
		what := "Maven libraries"
		if eco == "npm" {
			what = "Cordova plugins (npm)"
		}
		res.Warnings = append(res.Warnings, finding.Warning{Message: fmt.Sprintf("%s not checked for vulnerabilities: "+
			"the offline database has no %s data (run \"jarsight db update --ecosystem %s\")", what, eco, eco)})
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	oldest := db.Info.Oldest()
	if age := now().Sub(oldest); age > vuln.StaleAfter {
		res.Warnings = append(res.Warnings, finding.Warning{Message: fmt.Sprintf("the offline vulnerability database is "+
			"%d days old (run \"jarsight db update\")", int(age.Hours()/24))})
	}
	res.Notices = append(res.Notices, vuln.Notice+" Offline database downloaded on "+oldest.Format("2006-01-02")+".")
	return nil
}
