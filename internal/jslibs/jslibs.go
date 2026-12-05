// Package jslibs inventories the JavaScript side of hybrid apps (Cordova,
// Capacitor, Ionic, React Native...): JavaScript libraries bundled as
// files, recognized with the Retire.js patterns, and Cordova plugins.
//
// Known vulnerabilities of the JavaScript libraries come from the
// Retire.js data shipped in the binary, so they are reported offline too.
// Cordova plugins are npm packages; their vulnerabilities come from the
// online OSV.dev lookup, like the other libraries.
package jslibs

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/jarsight/jarsight/internal/apk"
	"github.com/jarsight/jarsight/internal/finding"
)

// Detection methods, recorded as component evidence.
const (
	MethodFilename      = "js-filename"
	MethodFileContent   = "js-content"
	MethodCordovaPlugin = "cordova-plugins"
)

// CordovaPluginsPath is where Cordova lists the plugins of an Android app.
const CordovaPluginsPath = "assets/www/cordova_plugins.js"

// maxScriptSize bounds the JavaScript files searched for library patterns.
// Bundles of several megabytes are common; larger files are usually not
// libraries and are skipped with a warning.
const maxScriptSize = 16 << 20

// Result is what Scan found.
type Result struct {
	Components []finding.Component
	// Findings are the known vulnerabilities of the JavaScript libraries.
	Findings []finding.Finding
	Warnings []finding.Warning
}

// Attribution credits the Retire.js data, reported when it was used.
func Attribution() string {
	return "JavaScript library data from Retire.js (https://github.com/RetireJS/retire.js), " +
		"Copyright 2018 Erlend Oftedal, licensed under the Apache License 2.0."
}

// Scan inventories the JavaScript libraries and Cordova plugins of pkg.
func Scan(pkg *apk.Package) *Result {
	res := &Result{}
	db := defaultDatabase()
	found := map[string]*finding.Component{} // by library name and version
	libs := map[string]*Library{}

	scripts := pkg.Match(func(name string) bool {
		return strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".mjs")
	})
	// Hybrid apps can ship thousands of scripts: search them in parallel,
	// then merge the results in file order so the report is deterministic.
	perFile := make([]fileResult, len(scripts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i, e := range scripts {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			perFile[i] = db.searchFile(e)
		})
	}
	wg.Wait()
	for i, fr := range perFile {
		name := scripts[i].Name
		if fr.warning != "" {
			res.Warnings = append(res.Warnings, finding.Warning{Path: name, Message: fr.warning})
		}
		for _, m := range fr.matches {
			conf := finding.ConfidenceHigh
			if m.method == MethodFilename {
				conf = finding.ConfidenceMedium // a file name can lie
			}
			ev := finding.Evidence{Method: m.method, Path: name, Confidence: conf}
			key := m.lib.Name + "@" + m.version
			if c, ok := found[key]; ok {
				c.Evidence = append(c.Evidence, ev)
				continue
			}
			libs[key] = m.lib
			found[key] = &finding.Component{
				Type:     finding.ComponentJavaScript,
				Name:     m.lib.Name,
				Version:  m.version,
				PURL:     m.lib.purl(m.version),
				Evidence: []finding.Evidence{ev},
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(found), func(a, b string) int {
		return cmp.Or(cmp.Compare(found[a].Name, found[b].Name), compareVersions(found[a].Version, found[b].Version))
	})
	for _, key := range keys {
		comp := found[key]
		res.Components = append(res.Components, *comp)
		res.Findings = append(res.Findings, libs[key].findings(comp)...)
	}

	plugins, warnings := cordovaPlugins(pkg)
	res.Components = append(res.Components, plugins...)
	res.Warnings = append(res.Warnings, warnings...)
	return res
}

type libMatch struct {
	lib             *Library
	version, method string
}

type fileResult struct {
	matches []libMatch
	warning string
}

// searchFile returns the libraries e contains. The content is more
// reliable than the file name; the name is the fallback for minified files
// without a banner.
func (d *Database) searchFile(e *apk.Entry) fileResult {
	if e.Size > maxScriptSize {
		return fileResult{warning: fmt.Sprintf("JavaScript file too large (%d bytes); not searched for libraries", e.Size)}
	}
	content, err := e.Read()
	if err != nil {
		return fileResult{warning: fmt.Sprintf("cannot read: %v", err)}
	}
	var out fileResult
	base := path.Base(e.Name)
	for _, lib := range d.Libraries {
		version, method := lib.matchContent(content), MethodFileContent
		if version == "" {
			version, method = lib.matchFilename(base), MethodFilename
		}
		if version != "" {
			out.matches = append(out.matches, libMatch{lib, version, method})
		}
	}
	return out
}

// findings returns the known vulnerabilities of version comp.Version.
func (l *Library) findings(comp *finding.Component) []finding.Finding {
	var out []finding.Finding
	for _, v := range l.Vulnerabilities {
		fixed, ok := v.affects(comp.Version)
		if !ok {
			continue
		}
		evidence := comp.Name + " " + comp.Version
		var fixedVersions []string
		if fixed != "" {
			evidence += " (fixed in " + fixed + ")"
			fixedVersions = []string{fixed}
		} else {
			evidence += " (no fixed version known)"
		}
		summary := strings.Join(strings.Fields(v.Summary), " ")
		out = append(out, finding.Finding{
			RuleID:   v.ID,
			Category: finding.CategoryVulnerability,
			Severity: v.severity(),
			Title:    shortTitle(cmp.Or(summary, "Known vulnerability in "+comp.Name)),
			Description: strings.TrimSpace(fmt.Sprintf("%s\n\n%s %s is affected. Upgrade it to a fixed version, or remove it if the app does not use it.",
				summary, comp.Name, comp.Version)),
			Location:   finding.Location{Path: comp.Evidence[0].Path, Detail: comp.Name + "@" + comp.Version},
			Evidence:   evidence,
			References: v.references(),
			CWE:        v.CWE,
			Vulnerability: &finding.Vulnerability{
				ID:            v.ID,
				Aliases:       v.Aliases,
				ComponentRef:  comp.PURL,
				FixedVersions: fixedVersions,
			},
		})
	}
	return out
}

func (v *Vulnerability) severity() finding.Severity {
	s, err := finding.ParseSeverity(v.Severity)
	if err != nil {
		return finding.SeverityUnknown
	}
	return s
}

func (v *Vulnerability) references() []string {
	var refs []string
	if strings.HasPrefix(v.ID, "GHSA-") || strings.HasPrefix(v.ID, "CVE-") {
		refs = append(refs, "https://osv.dev/vulnerability/"+v.ID)
	}
	return append(refs, v.Info...)
}

// reCordovaMetadata finds the plugin list at the end of cordova_plugins.js:
//
//	module.exports.metadata = { "cordova-plugin-camera": "6.0.0", ... };
var (
	reCordovaMetadata = regexp.MustCompile(`(?s)module\.exports\.metadata\s*=\s*\{(.*?)\}`)
	reCordovaEntry    = regexp.MustCompile(`["']([@A-Za-z0-9._/~-]{1,214})["']\s*:\s*["']([^"'\n]{1,64})["']`)
	reNPMName         = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)
	reNPMVersion      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$`)
)

// cordovaPlugins reads the plugin IDs and versions Cordova records in
// cordova_plugins.js. Plugin IDs are their npm package names.
func cordovaPlugins(pkg *apk.Package) ([]finding.Component, []finding.Warning) {
	e, ok := pkg.Lookup(CordovaPluginsPath)
	if !ok {
		return nil, nil
	}
	if e.Size > maxScriptSize {
		return nil, []finding.Warning{{Path: e.Name, Message: "Cordova plugin list too large; skipped"}}
	}
	data, err := e.Read()
	if err != nil {
		return nil, []finding.Warning{{Path: e.Name, Message: fmt.Sprintf("cannot read: %v", err)}}
	}
	m := reCordovaMetadata.FindSubmatch(data)
	if m == nil {
		return nil, []finding.Warning{{Path: e.Name, Message: "no plugin metadata found in the Cordova plugin list"}}
	}
	var out []finding.Component
	var warnings []finding.Warning
	for _, entry := range reCordovaEntry.FindAllSubmatch(m[1], -1) {
		name, version := string(entry[1]), string(entry[2])
		if !reNPMName.MatchString(name) || !reNPMVersion.MatchString(version) {
			warnings = append(warnings, finding.Warning{Path: e.Name,
				Message: fmt.Sprintf("unexpected Cordova plugin entry %q: %q", truncate(name, 60), truncate(version, 30))})
			continue
		}
		out = append(out, finding.Component{
			Type:     finding.ComponentCordovaPlugin,
			Name:     name,
			Version:  version,
			PURL:     finding.NPMPURL(name, version),
			Evidence: []finding.Evidence{{Method: MethodCordovaPlugin, Path: e.Name, Confidence: finding.ConfidenceHigh}},
		})
	}
	return out, warnings
}

// maxTitle bounds finding titles; some Retire.js summaries are long
// sentences, kept whole in the description.
const maxTitle = 90

func shortTitle(s string) string {
	if len(s) <= maxTitle {
		return s
	}
	cut := strings.LastIndexByte(s[:maxTitle], ' ')
	if cut < maxTitle/2 {
		cut = maxTitle
	}
	return strings.TrimRight(s[:cut], " ,.;:") + "…"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
