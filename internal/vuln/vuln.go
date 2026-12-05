// Package vuln looks up known vulnerabilities of inventory components in
// OSV.dev (https://osv.dev).
//
// Only the ecosystem, package name and version of each library are
// sent; nothing about the scanned application itself.
package vuln

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jarsight/jarsight/internal/finding"
)

// Notice credits the vulnerability data, as its licenses require.
const Notice = "Vulnerability data from OSV.dev (https://osv.dev), which aggregates sources such as " +
	"the GitHub Advisory Database (CC-BY 4.0)."

const (
	maxDetails    = 1500
	maxReferences = 5
)

// Options configures a lookup.
type Options struct {
	// BaseURL defaults to DefaultBaseURL.
	BaseURL string
	// CacheDir stores vulnerability records between runs; empty disables
	// the cache.
	CacheDir string
	// HTTPClient defaults to a client with a 60 s timeout.
	HTTPClient *http.Client
	// UserAgent defaults to "jarsight".
	UserAgent string
	// Concurrency bounds parallel record downloads; defaults to 8.
	Concurrency int
}

// Lookup returns a finding for every known vulnerability of the Maven
// libraries and Cordova plugins (npm packages) with a version. It fails if OSV cannot be queried: a scan
// that silently missed vulnerabilities would look clean.
func Lookup(ctx context.Context, comps []finding.Component, opts Options) ([]finding.Finding, error) {
	c := &client{
		base:      strings.TrimRight(opts.BaseURL, "/"),
		http:      opts.HTTPClient,
		userAgent: opts.UserAgent,
	}
	if c.base == "" {
		c.base = DefaultBaseURL
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 60 * time.Second}
	}
	if c.userAgent == "" {
		c.userAgent = "jarsight"
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = 8
	}

	var targets []finding.Component
	var queries []osvQuery
	for _, comp := range comps {
		pkg, ok := osvPackageOf(comp)
		if !ok {
			continue
		}
		targets = append(targets, comp)
		queries = append(queries, osvQuery{Package: pkg, Version: comp.Version})
	}
	if len(queries) == 0 {
		return nil, nil
	}
	refs, err := c.queryBatch(ctx, queries)
	if err != nil {
		return nil, fmt.Errorf("OSV query: %w", err)
	}

	records, err := fetchAll(ctx, c, &cache{dir: opts.CacheDir}, refs, workers)
	if err != nil {
		return nil, err
	}

	var out []finding.Finding
	for i, comp := range targets {
		seen := map[string]bool{}
		for _, ref := range refs[i] {
			v := records[ref.ID]
			if v == nil || v.Withdrawn != "" || seen[ref.ID] {
				continue
			}
			seen[ref.ID] = true
			out = append(out, toFinding(v, comp, queries[i].Package))
		}
	}
	return out, nil
}

// fetchAll downloads (or loads from the cache) every referenced record.
func fetchAll(ctx context.Context, c *client, ch *cache, refs [][]osvRef, workers int) (map[string]*osvVuln, error) {
	unique := map[string]osvRef{}
	for _, rs := range refs {
		for _, r := range rs {
			unique[r.ID] = r
		}
	}
	records := map[string]*osvVuln{}
	var todo []osvRef
	for _, r := range unique {
		if v := ch.load(r); v != nil {
			records[r.ID] = v
		} else {
			todo = append(todo, r)
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
		sem      = make(chan struct{}, workers)
	)
	for _, r := range todo {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			v, err := c.get(ctx, r.ID)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("OSV record %s: %w", r.ID, err)
					cancel()
				}
				return
			}
			records[r.ID] = v
			ch.store(v)
		})
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return records, nil
}

func toFinding(v *osvVuln, comp finding.Component, pkg osvPackage) finding.Finding {
	pkgName := pkg.Name
	fixed := fixedVersions(v, pkg)
	evidence := fmt.Sprintf("%s %s", pkgName, comp.Version)
	if len(fixed) > 0 {
		evidence += " (fixed in " + strings.Join(fixed, ", ") + ")"
	} else {
		evidence += " (no fixed version known)"
	}
	var vector string
	var score float64
	for _, s := range v.Severity {
		if sc, err := cvss3BaseScore(s.Score); s.Type == "CVSS_V3" && err == nil {
			vector, score = s.Score, sc
			break
		}
	}
	loc := finding.Location{Detail: pkgName + "@" + comp.Version}
	if len(comp.Evidence) > 0 {
		loc.Path = comp.Evidence[0].Path
	}
	return finding.Finding{
		RuleID:      v.ID,
		Category:    finding.CategoryVulnerability,
		Severity:    severity(v),
		Title:       title(v),
		Description: truncate(strings.TrimSpace(v.Details), maxDetails),
		Location:    loc,
		Evidence:    evidence,
		References:  references(v),
		CWE:         v.DatabaseSpecific.CWEIDs,
		Vulnerability: &finding.Vulnerability{
			ID:            v.ID,
			Aliases:       v.Aliases,
			ComponentRef:  comp.PURL,
			FixedVersions: fixed,
			CVSSVector:    vector,
			CVSSScore:     score,
		},
	}
}

// severity prefers the rating of the source database (GitHub reviews its
// advisories), then the CVSS v3 base score.
func severity(v *osvVuln) finding.Severity {
	switch strings.ToUpper(v.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return finding.SeverityCritical
	case "HIGH":
		return finding.SeverityHigh
	case "MODERATE", "MEDIUM":
		return finding.SeverityMedium
	case "LOW":
		return finding.SeverityLow
	}
	for _, s := range v.Severity {
		if s.Type == "CVSS_V3" {
			if score, err := cvss3BaseScore(s.Score); err == nil {
				return severityFromScore(score)
			}
		}
	}
	return finding.SeverityUnknown
}

func fixedVersions(v *osvVuln, pkg osvPackage) []string {
	var out []string
	for _, a := range v.Affected {
		if a.Package.Ecosystem != pkg.Ecosystem || a.Package.Name != pkg.Name {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" && !slices.Contains(out, e.Fixed) {
					out = append(out, e.Fixed)
				}
			}
		}
	}
	return out
}

func title(v *osvVuln) string {
	if s := strings.TrimSpace(v.Summary); s != "" {
		return truncate(s, 200)
	}
	if line, _, _ := strings.Cut(strings.TrimSpace(v.Details), "\n"); line != "" {
		return truncate(line, 200)
	}
	return v.ID
}

func references(v *osvVuln) []string {
	refs := []string{"https://osv.dev/vulnerability/" + v.ID}
	for _, r := range v.References {
		if len(refs) > maxReferences {
			break
		}
		if strings.HasPrefix(r.URL, "https://") && !slices.Contains(refs, r.URL) {
			refs = append(refs, r.URL)
		}
	}
	return refs
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// osvPackageOf returns the OSV package of the components OSV is queried
// for. JavaScript libraries are not: Retire.js data covers them offline.
func osvPackageOf(comp finding.Component) (osvPackage, bool) {
	if comp.Version == "" {
		return osvPackage{}, false
	}
	switch {
	case comp.Type == finding.ComponentLibrary && comp.Group != "":
		return osvPackage{Ecosystem: "Maven", Name: comp.Group + ":" + comp.Name}, true
	case comp.Type == finding.ComponentCordovaPlugin:
		return osvPackage{Ecosystem: "npm", Name: comp.Name}, true
	}
	return osvPackage{}, false
}
