// Package secrets finds credentials and sensitive URLs embedded in a
// package: in DEX strings, the manifest, string resources, assets, raw
// resources and native libraries.
//
// Reported values are redacted (except values that are public by design)
// and carry a short SHA-256 fingerprint, so that reports can be shared and
// compared without leaking the secrets they point at.
package secrets

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/data"
	"github.com/jarsight/jarsight/internal/android"
	"github.com/jarsight/jarsight/internal/android/axml"
	"github.com/jarsight/jarsight/internal/android/dex"
	"github.com/jarsight/jarsight/internal/android/resfile"
	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
	"github.com/jarsight/jarsight/internal/textscan"
)

const (
	// minRun is the shortest printable run scanned in binary files; the
	// shortest pattern (a private key header) is longer.
	minRun = 8
	// maxFileSize skips larger assets (media, bundled databases).
	maxFileSize = 64 << 20
)

// skipExt lists asset extensions that cannot hold readable secrets.
var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true, ".bmp": true,
	".mp3": true, ".mp4": true, ".ogg": true, ".wav": true, ".m4a": true, ".webm": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
}

// ruleSet is every rule, with the index of their anchors.
type ruleSet struct {
	rules []*rule
	index *anchorIndex
	// attribution credits the source of the imported rules.
	attribution string
}

var defaultRules = sync.OnceValue(func() *ruleSet {
	rules, err := loadRules(data.Secrets)
	if err != nil {
		panic("secrets: embedded data/secrets.json is invalid: " + err.Error())
	}
	imported, err := loadRuleFile(data.SecretsGitleaks, true)
	if err != nil {
		panic("secrets: embedded data/secrets-gitleaks.json is invalid: " + err.Error())
	}
	seen := map[string]bool{}
	for _, r := range rules {
		seen[r.ID] = true
	}
	for _, r := range imported.Rules {
		if seen[r.ID] {
			panic("secrets: rule " + r.ID + " is in both rule files")
		}
	}
	rules = append(rules, imported.Rules...)
	return &ruleSet{rules: rules, index: newAnchorIndex(rules), attribution: imported.Attribution}
})

// Attribution credits the source of the imported secret patterns; reports
// that contain a finding of an imported rule show it.
func Attribution() string {
	return defaultRules().attribution
}

// Result holds the secrets found in a package.
type Result struct {
	Findings []finding.Finding
	Warnings []finding.Warning
	// UsedImported is set when a rule imported from gitleaks found
	// something; reports must then credit it (see Attribution).
	UsedImported bool
	// URLs are the cleartext (http://) URLs found in code: DEX files, the
	// manifest and the JavaScript and HTML of hybrid apps, one per host,
	// in the order they were found. String resources, other assets and
	// native libraries are not searched: their URLs are mostly links
	// opened in a browser, or documentation of the libraries.
	URLs []URL
}

type scanner struct {
	pkg   *apk.Package
	rules []*rule
	index *anchorIndex
	// scratch is reusable state for the anchor index.
	scratch *anchorScratch
	res     *Result
	// seen deduplicates (rule, value, path).
	seen map[[3]string]bool
	// urls indexes urlOrder by host.
	urls     map[string]*URL
	urlOrder []*URL
}

// Scan looks for secrets in every supported location of the package.
func Scan(pkg *apk.Package) *Result {
	rs := defaultRules()
	s := &scanner{
		pkg: pkg, rules: rs.rules, index: rs.index, scratch: newAnchorScratch(len(rs.rules)),
		res: &Result{}, seen: map[[3]string]bool{}, urls: map[string]*URL{},
	}
	s.scanDEX()
	s.scanManifest()
	s.scanResources()
	s.scanFiles()
	for _, u := range s.urlOrder {
		s.res.URLs = append(s.res.URLs, *u)
	}
	return s.res
}

func (s *scanner) warn(path, format string, args ...any) {
	s.res.Warnings = append(s.res.Warnings, finding.Warning{Path: path, Message: fmt.Sprintf(format, args...)})
}

// check applies every rule to str and records what it finds at path/detail,
// including http:// URLs if urls is set.
func (s *scanner) check(str []byte, path, detail string, urls bool) {
	if urls {
		s.findURLs(str, path, detail)
	}
	s.checkSecrets(str, path, detail)
}

// checkSecrets applies to str the rules whose anchors it contains.
func (s *scanner) checkSecrets(str []byte, path, detail string) {
	s.index.candidates(str, s.scratch, func(i int, starts []int) {
		r := s.rules[i]
		for _, m := range r.matchesNear(str, starts) {
			key := [3]string{r.ID, m.material, path}
			if s.seen[key] {
				continue
			}
			s.seen[key] = true
			s.report(r, m, path, detail)
		}
	})
}

func (s *scanner) report(r *rule, m match, path, detail string) {
	v := m.value
	sum := sha256.Sum256([]byte(m.material))
	fp := hex.EncodeToString(sum[:])[:12]
	shown := v
	if !r.Public {
		shown = redact(v, r.Anchors)
	}
	s.res.UsedImported = s.res.UsedImported || r.imported
	s.res.Findings = append(s.res.Findings, finding.Finding{
		RuleID:      "JRS-SECRET-" + strings.ToUpper(r.ID),
		Category:    finding.CategorySecret,
		Severity:    r.Severity,
		Title:       r.Title,
		Description: r.Description,
		Location:    finding.Location{Path: path, Detail: detail},
		Evidence:    fmt.Sprintf("%s (sha256:%s)", shown, fp),
		CWE:         r.CWE,
		References:  r.References,
	})
}

func (s *scanner) scanDEX() {
	for _, e := range s.pkg.DEXFiles() {
		data, err := e.Read()
		if err != nil {
			s.warn(e.Name, "cannot read: %v", err)
			continue
		}
		_, err = dex.Strings(data, func(raw []byte) bool {
			s.check(raw, e.Name, "", true)
			return true
		})
		if err != nil {
			s.warn(e.Name, "cannot read DEX string table: %v", err)
		}
	}
}

// scanManifest checks string attribute values, e.g. API keys in
// <meta-data android:value="...">. Parse failures are reported by the
// manifest analyzer, so they are ignored here.
func (s *scanner) scanManifest() {
	data, err := s.pkg.ReadFile(apk.ManifestPath)
	if err != nil {
		return
	}
	doc, err := resfile.XML(s.pkg, data)
	if err != nil {
		return
	}
	var walk func(el *axml.Element)
	walk = func(el *axml.Element) {
		for _, a := range el.Attrs {
			if a.Value.Str != "" {
				s.check([]byte(a.Value.Str), apk.ManifestPath, manifestDetail(el), true)
			}
		}
		for _, c := range el.Children {
			walk(c)
		}
	}
	walk(doc.Root)
}

// manifestDetail names an element, using its android:name if it has one.
func manifestDetail(el *axml.Element) string {
	for _, a := range el.Attrs {
		if a.ResID == android.AttrName && a.Value.Str != "" {
			return el.Name + " " + a.Value.Str
		}
	}
	return el.Name
}

// scanResources checks string resources in resources.arsc.
func (s *scanner) scanResources() {
	raw, err := s.pkg.ReadFile("resources.arsc")
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.warn("resources.arsc", "cannot read: %v", err)
		return
	}
	table, err := resfile.Table(s.pkg, raw)
	if err != nil {
		return // reported by the manifest analyzer
	}
	table.ForEachString(func(id uint32, name, str string) {
		detail := name
		if detail == "" {
			detail = fmt.Sprintf("resource %#08x", id)
		}
		s.check([]byte(str), "resources.arsc", detail, false)
	})
}

// scanFiles checks assets, raw resources and native libraries, text or
// binary, through their printable strings.
func (s *scanner) scanFiles() {
	files := s.pkg.Match(func(name string) bool {
		if strings.HasSuffix(name, "/") || skipExt[strings.ToLower(path.Ext(name))] {
			return false
		}
		return strings.HasPrefix(name, "assets/") || strings.HasPrefix(name, "res/raw/") ||
			(strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so"))
	})
	for _, e := range files {
		if e.Size > maxFileSize {
			s.warn(e.Name, "file too large (%d bytes); not scanned for secrets", e.Size)
			continue
		}
		data, err := e.Read()
		if err != nil {
			s.warn(e.Name, "cannot read: %v", err)
			continue
		}
		urls := webCode(e.Name)
		textscan.TextRuns(data, minRun, func(run []byte) {
			s.check(run, e.Name, "", urls)
		})
	}
}

// RuleInfo describes a secret rule for documentation.
type RuleInfo struct {
	// ID is the rule ID of its findings, e.g. "JRS-SECRET-AWS-ACCESS-KEY-ID".
	ID          string
	Title       string
	Severity    finding.Severity
	Description string
	References  []string
	CWE         []string
	// Imported is set for rules imported from gitleaks.
	Imported bool
}

// Rules describes every secret rule, Jarsight's own first.
func Rules() []RuleInfo {
	rs := defaultRules().rules
	out := make([]RuleInfo, 0, len(rs))
	for _, r := range rs {
		out = append(out, RuleInfo{
			ID: "JRS-SECRET-" + strings.ToUpper(r.ID), Title: r.Title, Severity: r.Severity,
			Description: r.Description, References: r.References, CWE: r.CWE, Imported: r.imported,
		})
	}
	return out
}
